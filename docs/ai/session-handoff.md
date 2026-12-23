# Session Handoff

Dated resume head for genuinely open, disconnected, or unverified work.
Completed sessions and historical benchmarks prior to 2026-12-16 live in `git log`
(e.g. `git show HEAD:docs/ai/session-handoff.md`). Resume from
`git status --short`, `git log -1`, and [task router](task-router.md).

## Object/process/thread lifecycle revamp — 2026-12-23

Implemented across 2 waves of parallel `Gemini Helium (XHigh)` subagents + parent integration glue; prior static review findings below are now addressed in source and host-verified (see open/unverified items at end).

- **Termination & off-CPU sibling quiesce (`kernel/ps`, `kernel/compat`):**
  - `process_table.rs`: unified first-wins `try_claim_process_termination` / `try_claim_process_termination_for_handle` (`Won`/`AlreadyTerminated`/`DeferredForExec`/`Missing`), write-once `note_process_exit_status -> Option<bool>`, preserved `pending_exit_status` across `exec_in_progress`, and `exec_exit_finalizer_owed` + `take_terminal_exit_custody_for_handle` so `exec` `exit_pending` finalizes once without racing `exit_group`/fault/`SIGKILL`/foreign terminate. `terminate_user_process_once` now reports `AlreadyQueued` when another claimant already won.
  - `linux.rs::syscall_process_exit` & `windows/nt_dispatch/info.rs::nt_terminate_thread`: removed racy `thread_count == Some(1)` gate; non-group exits pass wait status through `exit_current_user_task_with_status` onto `Turn::last()` / `RetiredTaskCleanup.exit_wait_status`.
  - `process_termination.rs` & `lifecycle_broker_ops.rs`: replaced 100 ms timeout polling loop with Class55 off-CPU/borrower-drained `quiesce_process_siblings_off_cpu` (`ExecPending`/`TimedOut` skip teardown + emit diagnostic milestones), unified teardown (`teardown_process_resources`), gated `SIGCHLD` on `note_process_exit_status == Some(true)`, fixed `windows/job.rs::terminate_foreign_process` duplicate terminate, and handled `cleanup.aborted()` without `EXIT`/`SIGCHLD`.
- **Creation abort-vs-exit & fork lock-scope (`kernel/ps`, `kernel/mm`, `kernel/compat`):**
  - Added `aborted: bool` (`waited = true`, immediately reclaimable, invisible to `wait_for_child`, refuses `note_process_exit_status`) and `abort_suspended_user_process(identity)` / `abort_suspended_user_thread(tid, pid)` (suppressing `clear_child_tid`/`robust_list_*` on aborted threads).
  - Updated `fork.rs`, `fork_call.rs`, `proc_broker_ops.rs`, `futex_thread.rs`, and `windows/process_thread.rs` (including reverse-order TID byte rollback for `vfork`/`clone`, Win32 handle/TEB/stack rollback, and removing redundant `cancel_process_spawn`).
  - Added `with_fork_parent_state_split` / `with_fork_parent_vfork_state_split` (dropping `PAGER_VMA_WRITERS` before `fork_clone`), preallocated `ProcessAddressSpace::clone_user_space_cow_into`, batched `RemoteVfs` acquires in `acquire_cloned_service_handle_refs`, and stopped burning `frame_waits` on `MappingGrowth::Added`.
- **Direct `execve` completion notification (`kernel/ipc-runtime`, `services/loaderd`, `kernel/compat`):**
  - `kernel/ipc-runtime`: added `EndpointOwner::KernelNotify { process_id }` (zero message-queue allocation, separate 48/16 quota), `create_kernel_notify_endpoint`, `allow_notify_service_for_kernel_notify`, and single-endpoint `destroy_endpoint`.
  - `services/loaderd`: `image_staging.rs` fast-forwards ready `TicketState::Local` stages inline (up to 2 steps, so cached local static/dynamic execs finish in 1 RPC without `PENDING` or holding a staging slot) and `snapshot_client.rs` suppresses stale `ready_local` notify.
  - `ipc_helpers.rs` / `ipc_ops.rs`: `call_loaderd_exec_target` uses `ReplyAuthority::ReceiveThread`, `KernelNotifyEndpointGuard` + `LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER` + `wait_for_endpoint_notify_until`, strict reply validation matching `loader_client.rs`, deadline-clamped `cancel_work` (also on `POLL_WORK` transport error), and prompt exit cancellation.
- **Unified object release, `netd`, and `vfsd` custody (`kernel/ps/src/user`, `kernel/compat`, `services/netd`, `services/vfsd`):**
  - `kernel/ps/src/user`: unified `EpollOpenDescription` onto `LocalDescription` with lock-safe `Drop`, added `LocalReleaseEffects` and `KernelHandle::*local_descriptor_ref*`, strengthened `UnixSocketEndpoint::drop`, and added `HandleTable::*_with_report` (`release_all_service_handle_refs` wired via `close_all_with_report` + `release_closed_handle_report`).
  - `vfs_socket.rs`: replaced tombstone `RemoteVfsRefRegistry` with bucket-chained free-list, unified `retire_descriptor_handles(handles, CloseMode::{Explicit, Deferred})` with `render_node::reap_closed()` parity and `durable_epoch` inotify cleanup, and retained final `VFS_IPC_OP_CLOSE` errors outside `0 | EBADF | ESTALE` in `PENDING_VFS_MUTATIONS` (plus bounded ACK-drop telemetry).
  - `netd_refs.rs` / `vfs_meta.rs` / `services/netd`: fixed `QUEUE_SCAN_PER_CLAIM = 32` HOL starvation, added bounded multi-turn drain (`MAX_TURNS_PER_SWEEP = 8`), moved `service_deferred_transfer_releases()` ahead of `service_retired_task_runtime_cleanup()` in `boot.rs`, wired foreground `wait_for_pending_closes_on_enfile` single retry on `ENFILE`, separated socket removal from `retire_final` via `PendingRetirements` (preventing permanent non-zero `ref_replay` wedges), and typed `DirectCustody::{Charging, Funded, Releasing}`.
  - `services/vfsd/src/orphan_reclaim.rs`: FAT open-unlink immediately parks files under `ORPHAN_DIR_NAME/<seq>`, removed `.unwrap_or(true)` dirty-drain bug, and added `PendingOrphanReclaim` (`DrainPending -> UnlinkPending -> Reclaimed`, cap 256, 50 ms..5 s backoff) driven outside `VFS_STORAGE`.
- **Resource-return wait/notify (`kernel/hal`, `kernel/mm`, `kernel/ps`, `kernel/compat`):**
  - Added `kernel_hal::api::RES_*` hook bridge + `resource_wait_table.rs` (zero-alloc 64-slot SeqCst Dekker waiter table with Shuttle proof registration) + `RES_FRAMES`/`RES_COW_MAPPINGS`/`RES_VMA_STABLE`/`RES_PROCESS_SLOT`/`RES_TASK_SLOT`/`RES_JOB_PROCESS`/`RES_SIBLING_EXIT`, fixed `process_table` `kick_housekeeping()` calls inside `PROCESS_TABLE`, and fixed `sleep_unless` lost-wake gaps via `sleep_nanos_unless_with_post_arm` (`spawn.rs`, `current.rs`, `ipc_ops.rs`).
- **Docs & tooling (`procd` retirement cleanup):**
  - Added canonical [lifecycle-contract.md](lifecycle-contract.md); fixed `.cargo/config.toml` (`-p procd` removed), `bootstrap_spawn.rs`, `tools/xtask/src/{verify,native_abi}.rs`, `formal/{LoaderRequestAuthority.tla,system-flows.tsv,contracts.toml,implementation-mutations.tsv,smp-source-contracts.toml,concurrency-triangle.toml,run-source-conformance.sh,check-dispatch-source-contracts.py,check-kernel-policy-boundary.sh,rust-source-debt.tsv,models.md,CONFORMANCE.md,COVERAGE.md,coverage/release-proof-gaps.md}`, and 30+ live `docs/ai/*` and `docs/architecture/*` files; regenerated `docs/ai/formal-contracts.generated.md` and `docs/ai/performance/timeout-inventory.md`.
- **Verified (host, static & 1-vCPU KVM):** `cargo xtask check` PASS; signed build + 1-vCPU `cargo xtask kvm-smoke --chrome-compat-probe` PASS (`terminal_ms=635`, `chromeprobe: PASS (554 checks, 0 failures)`, zero `linux-exec-notify-fallback`/`process-teardown-skipped`/`vfs-checkpoint-ack-dropped`/`sibling-quiesce-timeout`/`ENFILE`/`FATAL` markers); unit tests **3,367 passed, 0 failed** (`kernel-hal` 123/1 ign, `kernel-mm` 274, `kernel-ipc-runtime` 124, `kernel-ps` 1,402, `kernel-compat` 774, `loaderd` 95, `vfsd --lib` 364/1 ign, `netd` 211/4 ign); `check-performance-contracts.sh`, `check-dispatch-source-contracts.py`, `check-system-flows.sh`, `ring3_provider_source_audit.py`, `check-kernel-policy-boundary.sh`, `run-source-conformance.sh` (`checks=1629 models=163`), `cargo xtask formal-contracts check` (`models=162 flows=86 transitions=1051 witnesses=1629`), `check-ring-proofs.py` (`252 sources, 738 proofs`), and `check-concurrency-triangle.py` (`scenarios=45 atomic_edges=92 herd_litmus=101`) all PASS.
- **5 ms / 1 ms step-ceiling polling removed + `check-rust-source-contracts.py` green:**
  - Removed unused `pub(crate) fn submit_batch` wrapper in [dvm_block.rs](../../kernel/io-manager/src/io/dvm_block.rs) and dead `demand_warm.rs` path literal in this doc; `python3 formal/check-rust-source-contracts.py` now **PASS** (`1751 Rust files, 286 critical/high surfaces, 1669 documented source paths`).
  - Added edge-triggered `ResourceEpochSnapshot` / `snapshot_resource_epochs` / `wait_for_resource_change` in [resource_wait.rs](../../kernel/ps/src/multitask/resource_wait.rs) (re-exported via `multitask` / `kernel_ps::api`), wired `RES_VMA_STABLE` notification into `PagerFaultInstallPermit::drop` (`slot.rs`) and `VmaStableNotify::disarm()` (`pager_vma.rs`, `fork_hold.rs`), and removed `FORK_FRAME_STEP_NS` (5 ms) / `FORK_VMA_STABLE_STEP_NS` (1 ms) / `pager_admission.rs` (1 ms) polling steps (keeping a 50 ms watchdog only for rare IRQ/locked releases).
  - Re-ran `cargo xtask check`, `dvm_block` (30/30), `resource_wait` / `pager_vma`, `proc_broker_ops` (50/50), and signed `cargo xtask build` (`stage: timing total=3.590s`): all **PASS**.
- **Measured benchmarks (`build/verify/life1223/` vs `build/verify/tail1223/`, 8 vCPU Cloud Hypervisor, `PERF_GAP_EXACT_REAP=1`, `RUSTOS_AUTO_RECLAIM=0`, matched `bzImage` + `seed.img`):**
  - `launch-entry` (`tmpfs`, 3 boots median p50 / median p99 / worst max, µs): `exec-span` **`11,807.9 / 17,103.5 / 26,997.0 → 1,185.4 / 2,985.3 / 6,776.2`** (`p50 9.96×`, `p99 5.73×`); `child-entry` **`12,245.7 / 19,409.2 / 29,311.1 → 1,613.9 / 4,715.4 / 11,903.4`** (`7.59×`); `reaped` **`12,313.3 / 19,731.7 / 29,392.1 → 1,664.7 / 6,960.2 / 15,561.4`** (`7.40×`); `fork-return` `368.8 / 3,144.8 → 355.1 / 2,016.3` (`p99 1.56×`). Linux control `exec-span`: `264.3 / 696.2 / 1,704.1` (old `283.2`).
  - `launch-entry-fat` (`FAT/DVM`, 3 boots median p50 / median p99 / worst max, µs): `exec-span` **`11,877.3 / 14,334.0 / 18,710.7 → 1,317.6 / 3,731.4 / 5,583.0`** (`p50 9.01×`, `p99 3.84×`); `child-entry` **`12,331.6 / 15,885.7 / 20,810.8 → 1,706.0 / 4,995.0 / 6,959.4`** (`7.23×`); `reaped` **`12,389.5 / 16,210.6 / 20,896.9 → 1,760.7 / 5,963.9 / 7,125.4`** (`7.04×`). Linux control `exec-span`: `293.8 / 719.3 / 1,565.6` (old `276.0`).
  - `cow3` (3 boots, `rc=0`), `fork-handoff` (1 boot, `rc=0`), `unix-rights` × 2 (1 boot each, `rc=0`): **caveat — host CPU governor is `powersave`** (`scaling_cur_freq` fluctuated between `1.68 GHz` and `3.99 GHz`, moving `ipcbench` `tsc_overhead` `20 → 60 ns`, `null_syscall_getpid` `180 → 300–530 ns`, `vmexit_cpuid` `1,031 → 1,713–2,424 ns` across boots). Under `powersave`, `cow3` `metric=2` moved `1.63 → 2.41 µs` across all 3 boots (needs re-measurement under pinned `performance` governor to separate `powersave` from `PagerFaultInstallPermit::drop`'s `notify_resource(RES_VMA_STABLE)`). `cow3` `4 KiB res=0` p99 improved `2,113.0 → 942.1 µs` (`2.24×`), `16 MiB res=0` p99 `5,372.5 → 2,740.3 µs` (`1.96×`), `16 MiB res=1` fork p50 `885.5 → 840.8 µs`.
- **Open / unverified:**
  - `formal/ring-proof-kernel/` Shuttle proof compilation/execution, TLC re-run on updated `LoaderRequestAuthority.tla`, `formal/verify-all.sh --profile pr`, and multi-vCPU SMP smoke were not run.
  - Re-measure `cow3` `metric=2`, `fork-handoff`, and `unix-rights` under a pinned `performance` governor (and check whether `PagerFaultInstallPermit::drop` should skip `advance_epochs` / `mfence` when `waiting_count == 0` or only notify when a writer actually waits).
  - Historical `docs/ai/performance/{ring3-redesign-plan,ipc-queued-tail-plan,ipc-lane,ring3-structure-audit,os-vs-linux-2026-12-16}.md` and dated benchmarks left as historical snapshots.

## Chrome startup — agy `d89645f6` continuation, 2026-12-23

- Supersedes the experimental settings below. FAT `FcStatChecksum` validates the baked **directory** checksum, but `FcDirCacheMapHelper` also needs a nonzero **file** mtime to select a cache. `fat_image` now writes a deterministic valid FAT date; `vfsd` preserves immutable timestamps across lookup, open and stat without applying POSIX-node permissions. No browser-specific VFS branches, launch flags or cache validation overrides. `c7fc2` → `resume-fc` (instrumented): large bulk reads 119.24 → 0.53 MiB, six `.NEW` cache rewrites → none, launch → first submit 3046 → 2188 ms.
- Removed the opt-in partial exec snapshot and broker ABI, loader tail-read privilege, separate `demand_warm` memfd, `FC_DEBUG`/`vprof`, speculative buffer/cache increases, redundant admission counters and unused copy-only clean reader. Kept the full sealed executable path, pre-existing library demand mapping, production clean-frame bridge, storage headroom and parallel independent readers. Moved stale-proof and inotify tests to the production bridge. Fixed the stale lifecycle test delimiter after thread-exit notification retirement.
- Static review + isolation (`build/chrome-opt/`, disposable clones of `os.img`, same 16-vCPU Chrome launch, 4 GiB RustOS + 2 GiB DVM, 8 s hold). `resume-fc`'s 2188 ms is one launch-log → first external GPU submit, not click → display. The 306,789,704-byte snapshot completed in full before launch. `resources.pak` (26,427,499 B) and ICU (10,824,576 B) exceed the shared-backing clone cap (8 MiB), and shared frame writes are ≤256 KiB. The instrumented large backing plans all reported `cached=0`. This is not evidence for a 192 MiB vfsd byte cache or 1 MiB memfd chunks.
- `resume-final` (12 MiB storaged) wasted 1461–1591 windows by read 5120. Retained a 128 MiB on-demand ceiling, not a preallocation. `stable` (3) mean snapshot/launch→submit/sum 1067/3142/4209 ms, `ab` (3; restored buffer/cache/read-ahead settings, not retired ABI or diagnostics) 1331/2430/3761. Read 1024→5120 cumulative waiting was similar (1061 vs 1071 ms, overlapping), so not all of the difference can be ascribed to reduced I/O. `fair` (only per-stream share changed vs `stable`, 4 completed runs) 1370/2661/4031. The old floor could allocate 8×8 against 40 tickets. Eight nonzero-depth streams now target 5 each; logged `streams` counts tracked entries, not necessarily all active. Do not claim precision from small samples or sum overlapping stages.
- `fair-3` failed before Chrome (`virtgpu: FAIL params`, EIO; `fair-3-diag/`). A pre-publication ENODEV was latching `lost` even on never-bound render fds, making the next discovery ioctl return EIO. Fixed and unit-tested without weakening post-publication/provider-loss handling. Logs do not establish which first ioctl failed. `fair-4/5` are separate runs, not replacements hidden under the same name.
- Follow-up: mutable read/unlink/rmdir now propagate writeback errors before path invalidation. Last-close cleanup still has no failure/retry owner (`note_close_node`, `finish_pending_close_unlink_unlocked` ignore final cleanup errors after handle retirement). Address with persistent orphan identity and retry custody, not by looking up a possibly reused name. Existing optional GLib schema/UPower, console abandoned-caller and `netprobe` timeout diagnostics also occur in historical runs.
- Discarded the indexed pump experiment (`index` 3-run mean 1233/3140/4374 ms); retained fair sharing and the GPU correction. Final `confirm-1/2` 16-vCPU runs passed (1417.8/2331/3748.8 and 1354.8/2473/3827.8 ms, mean 1386.3/2402/3788.3 vs historical `c6` 1296.1/3009.7/4305.8). No detected fault signatures. Stopped further repetitions at user request; exclude incomplete `confirm-3`. Final check, signed build, verify-dvm, 1314 host tests (one ignored), 1-vCPU Chrome probe (554 checks) and diff check passed. No PR seal or commit. Final host-pressure, service restart/replay and forced GPU startup ordering not verified.

## Commercial-Grade 4-Pillar Optimization (`io_uring` + Unified Cache + VFS Off-Lock + Zero-Pool/THP), 2026-12-23

- **Implemented in parallel with 4 `Gemini Helium (High)` subagents + parent integration glue:**
  - **Pillar 1 (Unified Single Page Cache):** [vfs_clean_cache.rs](../../kernel/compat/src/vfs_clean_cache.rs) dynamic RAM-scaled budget (`1/16` RAM, 8 MiB floor → 256 MiB @ 4 GiB / 512 MiB @ ≥8 GiB), dynamic power-of-2 hash buckets, lock-free-outside-`CACHE` pressure reclaim (`Dirty`/`Filling`/`RetiredPinned`/pinned protected); [library_cache.rs](../../kernel/compat/src/library_cache.rs) + [library_object_ops.rs](../../kernel/compat/src/user/syscall/linux/library_object_ops.rs) Ring 0 zero-IPC clean-cache bridge (up to 8 contiguous pages on cold `FAULT_QUERY` miss); proactive hook wired in [memory_pressure.rs](../../kernel/compat/src/memory_pressure.rs).
  - **Pillar 2 (DVM `io_uring` + `storaged` QoS):** [rustos-dvm-block.c](../../driver-domains/linux/package/rustos-dvm-block/src/rustos-dvm-block.c) raw-syscall Linux `io_uring` (`CONFIG_IO_URING=y` in Linux 6.12.94, depth `64`, `fixed_buffers=1`, `fixed_files=1`, `512 KiB` contiguous read coalescing, 4w pthread fallback) + batched `watchdog_fd` (`WATCHDOG_BATCH_MAX = 32`); [read_engine.rs](../../services/storaged/src/read_engine.rs) + [block.rs](../../services/storaged/src/block.rs) (`AHEAD_IN_FLIGHT_LIMIT = 40`, 14 dedicated demand slots, `has_waited_demand()` deferral, demand cache protection); [dvm_block.rs](../../kernel/io-manager/src/io/dvm_block.rs) 8-byte volatile word loops + batched `COMPLETION_CONSUMER_OFFSET` release store.
  - **Pillar 3 (VFS off-lock & fast-close):** [tmpfs.rs](../../services/vfsd/src/tmpfs.rs) + [state_storage.rs](../../services/vfsd/src/state_storage.rs) + [state_files.rs](../../services/vfsd/src/state_files.rs) off-lock `shared_backing_path_unlocked` (drops `VFS_STORAGE` + `SHARED_PATH_FILES` during read/copy, reuses `file_bytes_cache`, skips FAT flush on clean read-only `SharedPathEntry`), `INOTIFY_INIT`/`FCNTL` routed through delegated description ledger (cutting `rootd` sync checkpoints), `from_local_cache` Ring 0 `clean_cache::supply` fix + first-map `bind`, POSIX same-path self-rename (`old_key == new_key && !no_replace`) no longer returns spurious `EBUSY`.
  - **Pillar 4 (Background zero-pool + 2 MiB THP):** [zero_pool.rs](../../kernel/mm/src/memory/phys/zero_pool.rs) lock-free Vyukov MPMC `ZeroFramePool<512>` (2 MiB, `memset` outside allocator lock, watermark drain), wired into `frame_capability.rs`/`phys.rs`/`address_space.rs` + idle hook in [mod.rs](../../kernel/ps/src/multitask/mod.rs) (`zero_pool_scrub_step(16)`); [huge.rs](../../kernel/mm/src/memory/address_space/huge.rs) empty-range guard fix + opportunistic 2 MiB PDE mapping for aligned `>= 2 MiB` RW+NX anon spans with exact mixed rollback/ledger accounting.
- **Verified:**
  - Focused tests: `kernel-compat` (`vfs_clean_cache`/`library_cache`/`library_object_ops`) **37/37**, `storaged` **65/65**, `kernel-io-manager` (`dvm_block`) **27/27**, `vfsd` **359/359** (1 ignored), `kernel-mm` **271/271** (`0 warnings`), `run-dvm-timeout-tests.sh` **4/4** (`io_uring enabled`), `rebuild-block` PASS (50 signed modules).
  - Integrated `cargo xtask check && cargo xtask build && cargo xtask verify-dvm`: **PASS** (`stage total=3.685s`).
  - Live 16-vCPU Chrome (`c4-{1,2,3}`, disposable `os-copy.img`, **`io_uring enabled depth=64 fixed_buffers=1 fixed_files=1`** confirmed 3/3):
    - `c4-1`: `snap 1,130.8 | la→wl 727 | wl→fr 2,346 | la→fr 3,073 | TOT 4,204 ms` (`s=0/0/0`, `sr=5,120`, `w=1,062`, `wst=0`, `cap=48`)
    - `c4-2`: `snap 1,309.2 | la→wl 840 | wl→fr 3,059 | la→fr 3,899 | TOT 5,208 ms` (`s=0/0/0`, `sr=5,120`, `w=1,087`, `wst=12`, `cap=48`, host spike `max=71 ms`)
    - `c4-3`: `snap 962.1 | la→wl 816 | wl→fr 2,201 | la→fr 3,017 | TOT 3,979 ms` (`s=0/0/0`, `sr=5,120`, `w=1,078`, `wst=0`, `cap=48`)
    - **3-run avg: `4,464 ms`** (`-1,069 ms` vs `p123` `5,533 ms`, `-1,000 ms` vs `final` `5,464 ms`, and beating `f5` warm `4,606 ms` even on `os-copy.img`; `c4-3` broke **`< 4.0 s`**).
- **Remaining / deferred:**
  - Formal harnesses/PR seal intentionally skipped per user request ("하네스까지는 좀 과함"); note `dvm_block.rs` multiline anchor formatting in `concurrency-triangle.toml` and `CONFIG_IO_URING=y` pinning in `verify-kernel-config.sh`.
  - Cross-path FAT `rename` over open handles remains `EBUSY` (requires extending `VFS_DESCRIPTION_UPDATE` `path_len == 0` contract + orphan table).
  - Pre-existing `kernel-compat` test failure `proc_exit_watch::tests::both_retirement_paths_publish_through_the_one_lifecycle_record` unchanged.
  - Real `~/.local/share/rustos-disks/os.img` never mutated.

## Chrome Startup Phases 0, 1, 3 & `storaged` Cache Tuning, 2026-12-23

- **F5 baseline (`build/chrome-opt/f5-guest.log`, 16 vCPU, 6144 MiB, `os.img`):** Chrome click → first `virgl-dmabuf submit accepted` = **`4.61 s`** (`930 ms` 306.8 MB executable snapshot + `3,676 ms` post-launch; `launched → wl1` `1,099 ms`; `virtgpu-profile` before first frame `14.0 ms`).
- **Phase 0 (16-vCPU Chrome `SIGSEGV`) — FIXED & VERIFIED (10/10 `sig=0 ref=0 mal=0`, plus 100% clean across all `p13c`/`p13d`/`p3only` runs):**
  - `kernel/ps/src/multitask/pager_vma.rs`: `fault_charge_group` returns `Result<usize, PagerVmaError>` and `library_object_ops.rs` maps `Unstable => LINUX_EAGAIN` (retry without denial) instead of `ESTALE`.
  - `kernel/hal/src/arch/idt/{handlers,user_exceptions}.rs`: `handle_unhandled_user_page_fault` uses entry-latched `cr2` without re-reading clobbered hardware `CR2`.
  - `kernel/compat/src/library_cache.rs` + `mm_broker_ops.rs`: atomic `create_demand_with_locator` closing the `create_demand`/`set_locator` lock gap.
  - `kernel/compat/src/pager.rs`: fixed `adopt_rendezvous_reply` TOCTOU (`offered_run_pages_for_reply`/`reply_dispatch_wire`) where `Unstable`/`Stale` VMA reads collapsed `map_run_pages_offered` to `1` and falsely triggered `note_file_fault_denied`.
- **Phase 3 (DVM 4-worker parallel read pool + out-of-order `completion_ring`) — KEPT & BIG WIN:**
  - `driver-domains/linux/package/rustos-dvm-block/{rustos-dvm-block.mk,src/rustos-dvm-block.c}`: added `DVM_BLOCK_READ_WORKERS = 4` pool with per-worker 64 KiB bounce buffer, `WATCHDOG_FLAG_REQ_PRECONSUMED`, per-slot deadlines, and strict drain barriers for non-read ops. Ring0 `kernel/io-manager/src/io/dvm_block.rs` already matched completions out-of-order.
  - Updated `formal/dvm-block-transport/DvmBlockTransport.{tla,cfg}` (`activeSet`, `BarrierIsolation`, credit guard); **TLC PASS** (`generated=66814 distinct=15334 depth=20`).
  - **Measured 16-vCPU Chrome (`p3only-3` vs `p123-1/4`, `os-copy.img`, 3/3 `rc=0`, `sig=0/0/0`):**
    - 307 MB full SHA-256 snapshot: **`1,533–1,725 ms` → `549.8 ms`** (`read_us 536 ms`, `write_us 53 ms`, `hash_us 270 ms`, `storaged_max_us 106 → 9.8 ms`, `3.0×` vs `p123`, `1.7×` vs F5 warm `930 ms`).
    - Total (`pre + la → first_frame`): `p3only-1/2/3` = **`5,905 / 5,311 / 4,973 ms`** (`os-copy.img`).
    - `storaged` `stall_us`: `2,906–3,477 ms` → **`2,129 ms`** (`p3only-3`).
- **Phase 1 (demand-paged `execve` + `demand_warm`) — IMPLEMENTED, KEPT OPT-IN (`RUSTOS_EXEC_DEMAND_MAP`):**
  - Full ABI/kernel/service plumbing in place (`rustos-user-abi`, `vfsd` header-only shortcut, `loaderd` `LOADER_OP_SPAWN_EXEC` + `LOADER_OP_EXEC_TARGET`, `kernel/compat` `DemandFile` VMAs, `vfsd::library_read_worker::COLD` `Lane<4>`, `read_cold_library` using `read_mapped_at_tracked`, plus the removed `demand_warm.rs` generation-bound sequential `4 MiB` background pre-warm wired to `clean_cache::retire_hook` / `invalidate_if_stale`).
  - **Bug fixed during A/B:** `p13b` regressed because `LOADER_OP_EXEC_TARGET` was missing from `allow_demand_map`, causing two simultaneous 307 MB child snapshots (`op=12 errno=11`). Adding `LOADER_OP_EXEC_TARGET` (`p13c`) eliminated all child snapshots/errors (`3/3 rc=0`, `sig=0/0/0`, `e11=0`).
  - **Measured A/B (why kept opt-in):**
    - Pure `demand-map` (`p13c-3` / `p13d-3`): `pre 12.9–14.3 ms`, **`la → fr 5,785–5,859 ms`**, **`TOT 5,799–5,872 ms`** (`sr=21,504`, `w=2,992`, `wst=869`, `cap=8`).
    - `demand-map + demand_warm` (`dw-{1..5}`): slashed thrashing (`sr=6,144`, `w=1,236–1,276`, `wst=211–246`), **but** synchronous `WarmSlot::create` + `ftruncate(307 MB)` (`pre 190–764 ms`) and `~200 MB/s` background warm (`dw 1,224–1,815 ms`) plus per-60 KiB `#PF → pagerd → vfsd` round-trips gave **`TOT 5,861–6,725 ms` (avg `6,277 ms`)**. (`dw-5` also showed 3× `vector=14` on exiting child `pid=270` `pager-user-fault-vma-rejected arg1=0x3`.)
- **`tmpfs` `MAP_SHARED` transfer buffer fix — KEPT & BIG `storaged` WIN (`services/vfsd/src/tmpfs.rs`):**
  - `ensure_shared_with_reader` and `flush_shared_entry_data` previously used `CHUNK = TMPFS_BLOCK_SIZE` (**4 KiB**), causing thousands of synchronous `read_mapped_at` + `SYS_PWRITE64` round-trips on `resources.pak`, `icudtl.dat`, `*.pak`, `Cookies`, `GPUCache`, and `mesa_shader_cache/index` (`o39 = 263–341 ms`).
  - Widened to `SHARED_PATH_IO_CHUNK_BYTES = 256 KiB` (with 4 KiB OOM fallback).
  - **`final-{1..5}` (default build, 16-vCPU `os-copy.img`, 5/5 `rc=0`, `s=0/0/0`):**
    - `vfsd → storaged` reads: **`17,408` → `5,120` (-71%)**
    - `waited`: **`1,190–1,261` → `1,048–1,078` (-15%)**
    - `ahead_wasted`: **`119–204` → `0 / 0 / 0 / 4 / 81`**; `depth_cap`: **`15–27` → `48` (4/5)**
    - `snap`: **`1,544–1,659 ms` → `1,234–1,454 ms` (avg `1,313 ms`, `-285 ms`)**
    - `TOT`: **`5,078–6,113 ms` (avg `5,464 ms` vs `p123` avg `5,533 ms`)**
- **Measured root causes still separating RustOS (`4.6–5.5 s`) from Linux (`~1 s`):**
  - `vprof` (`prof-1` / `prof2`): (1) full synchronous copy for `execve` + read-only `MAP_SHARED`; (2) 4-hop `Chrome → vfsd → storaged → DVM` 64 KiB I/O where single DVM `pread_max_us` spikes (`136–138 ms` on `os-copy.img`, `25 ms` on `f5` `os.img`) directly hit `Affiliation Database` (`136.2 ms`) and `Cache_Data/index` (`139.5 ms`); (3) no Ring0 unified single page cache yet (307 MB binary cannot avoid per-60 KiB `#PF → pagerd → vfsd` IPC); (4) synchronous `rootd` close checkpoints (`CLOSE = 138 ms`), partial `PREAD64` (4,500 calls), FAT `rename` `EBUSY` (6–7×), and no background zeroed-frame pool.
- **Commercial-grade next steps:** Unified single page cache (Ring0 frames + Ring3 policy), DVM `io_uring` + 256 KiB–1 MiB scatter-gather + `storaged` demand/ahead slot QoS, `rootd` fast-close/batched checkpoint ACK, background zeroed-frame pool + 2 MiB THP, and VFS pending-unlink/shadow-inode to absorb FAT `rename` `EBUSY`.
- **Earlier safe tuning (kept):** `WINDOW_LIMIT = 2048` (128 MiB), `AHEAD_IN_FLIGHT_LIMIT = 44`, `TOP_UP_BATCH_LIMIT = 24`, `LOCAL_MEMFD_WRITE_CHUNK_BYTES = 1 MiB`, `FILE_BYTES_CACHE_BUDGET_BYTES = 192 MiB`, generic `ReadStage` wake in `bulk_lanes.rs`.
- **Pre-existing / open items:**
  - Pre-existing `kernel-compat` host test failure: `user::syscall::linux::proc_exit_watch::tests::both_retirement_paths_publish_through_the_one_lifecycle_record` (`proc_exit_watch.rs:360:14`, expects doc comment in `offload_ops.rs`).
  - PR formal profile is unsealed (`formal/verify-all.sh --profile pr` not run).
  - Real `~/.local/share/rustos-disks/os.img` was never mutated; all measurements used disposable `cp --reflink=auto` copies deleted via `trap`.

## Ring 3 Parallelization Waves 1–7 & Safe-Maintenance Docs, 2026-12-23

- **AI maintenance guidance (5 files):** Added "Safe maintenance" readability/misuse-resistance rules to `AGENTS.md`, `services/AGENTS.md`, `docs/ai/README.md`, `docs/ai/core-engineering-contract.md`, and `docs/ai/task-router.md`.
- **Integrated Waves 1–7 (resumed & finished from `pi` session `01a29ea4-ea99-771e-9c97-358cee0e5402`, no commit):**
  - **Wave 1 (`storage-core`, `storage-fat`, `vfsd`):** Detached parallel mapped-read contexts (`libs/storage-fat/src/read_map/parallel.rs`) with per-worker scratch and mount/generation/proof revalidation.
  - **Wave 2 (`vfsd`):** Applied `vfs.patch` from `/home/hongii2/ring3-waves.ZLzA25` (`services/vfsd/src/{lib,lookup,lookup_lane,main,state_files,state_storage}.rs`). Two bounded lookup workers (8 slots) prepare independent immutable-root FAT `OPENAT`/`STATX`/`NEWFSTATAT`/`ACCESS`; receive owner retains reply authority, revalidates mount/epoch/proof, and publishes opens via `publish_open_handle_inner` (including `O_DIRECTORY` check).
  - **Wave 3 (`loaderd`):** Bounded PE snapshot pipeline (`services/loaderd/src/pe_pipeline.rs`) overlapping registry acquisition with main-image admission and up to two DLL snapshots with ordered parsing.
  - **Wave 4 (`syscalld`, `rustos-user-abi`, `kernel/compat`):** Lazy resident Win32 bulk workers (`services/syscalld/src/win32_lane.rs`, limit 4 through terminal detached reply, saturation returns `STATUS_NO_MEMORY`).
  - **Wave 5 (`storaged`, `pagerd`, `vfsd`):** Per-backing-disk mutation admission (`services/storaged/src/{admission,block,main}.rs`, global 4-mutation budget, endpoint-registration retry amplification kept fixed) and bounded two-entry library warming (`services/pagerd/src/library_warm/lane.rs` + `services/vfsd/src/library_read_worker.rs`).
  - **Wave 6 (`runtimed`, `initd`):** Two bounded launch workers (`services/runtimed/src/launch_pool.rs`) with package/desktop conflict serialization and `pending_launch` commit visibility; parallel bootstrap service spawn cohort (`services/initd/src/spawn_cohort.rs`).
  - **Wave 7 (`uiserver`):** Bounded parallel cursor raster preparation (`services/uiserver/src/canvas/cursor_preparation.rs`, 1-credit channel with inline fallback) and Wayland SHM opacity analysis.
- **Integration fixes made while finishing:**
  - `formal/run-source-conformance.sh`: Updated `RunningProcesses` watch-mutation check (`self.wire.take()` count `4 → 5` for `commit_launch`, and `project_into` filter `pending_launch.is_none()` before `.take(MAX_RUNTIME_PROGRAMS)`).
  - `services/pagerd/src/main.rs:969`: Replaced invalid `// timing(terminal):` above `sleep_millis(60_000)` with `// timing(park):` directly on the sleep call so `cargo xtask check` passes.
- **Verified:**
  - **Host tests (`1,671 passed, 0 failed`):** `loaderd` 90, `pagerd` 77, `storage-core` 15, `storage-fat` 79, `syscalld` 80, `vfsd` 357 (1 ignored), `initd` 56, `runtimed` 215 (2 ignored), `storaged` 64, `uiserver` 447 (2 ignored), `rustos-user-abi` 191.
  - **Workspace & contracts:** `cargo xtask check` PASS; `cargo xtask formal-contracts check` PASS (`models=162 flows=86 transitions=1051 witnesses=1629`); `bash formal/check-performance-contracts.sh` PASS; `python3 formal/check-rust-source-contracts.py` PASS (`1747` files, `284` critical/high surfaces, `1584` documented paths); `python3 formal/check-dispatch-source-contracts.py` PASS; `python3 tools/ring3_provider_source_audit.py` PASS; `bash formal/run-source-conformance.sh` PASS (`checks=1629 models=163`).
  - **Live KVM (signed fresh build, logs in `build/ring3-waves/`):**
    - 1-vCPU `kvm-smoke --chrome-compat-probe`: **PASS** (`terminal_ms=305`, `chromeprobe: PASS (515 checks, 0 failures)`).
    - 4-vCPU `kvm-smoke --no-build --rustos-vcpus 4 --gui-dvm-surfaces --dvm-gpu-rpc --exercise-input --launch-desktop win-latency-probe.desktop --expect 'winlat: done cases=14 failed=0'`: **PASS** (`terminal_ms=662`, `occupancy class=syscalld.win32_bulk limit=4 in_flight=0 high_water=2 refused=0`, `winlat: done cases=14 failed=0`, `RSDVMGR1` + `virtgpu render probe` PASS, `initd` spawned `netd` & `devmgrd` concurrently).
- **Open / unverified:**
  - PR formal profile is **unsealed** (`bash formal/verify-all.sh --profile pr` was not run).
  - Linux DVM still executes block requests through a single FIFO worker, so `storaged` per-disk concurrency does not yet imply parallel physical I/O.
  - `--library-map-probe` on the non-probe `--no-build` image failed with `diagnostic refused errno=1` (`SYS_RUSTOS_LIBRARY_MAP_PROBE` requires its probe build flag); re-run with a probe-enabled build when validating library-map telemetry.
  - Before/after throughput and p99 benchmarks (1–16 vCPU `perf-gap`, `vfs-fsync-tail`, `core_gui`, Chrome multi-process startup) were not run for Waves 1–7.
  - Temporary staging directory `/home/hongii2/ring3-waves.ZLzA25/` was left intact (contains `base.tar` and generated `.patch` files).
  - Note: earlier boot logs still show pre-existing `errno=11` on initial `chromeprobe`/`faultprobe` launch attempts before `dvm-block: first completion observed`, after which `runtimed` retries succeed cleanly.

## Wave 14 — DVM SPSC Ring, UI/Input Isolation, FAT/UDP Tails & `RDB1` Debugcon, 2026-12-22

- **Completed and verified (PR formal gate sealed, no commit):**
  - **DVM SPSC completion relay (`RUSTOS_DVM_DMABUF_IOCTL_COMPLETE`):** Replaced `AF_UNIX SOCK_SEQPACKET` + sysfs `pwrite` with a 4-slot `alignas(64)` SPSC ring + Dekker `SeqCst` futex + `scope=completion-worker` RR9 (`RLIMIT_RTTIME` 50/100 ms); `rustos_dvm_ivshmem_uio.c` remains sole trusted BAR2/doorbell writer. `S48rustos-dvm-net` updated to replace 20 s `stop_relay gpu` on unprimed EGL hangs with bounded `abort_gpu_prime` (`kill -KILL` + `wchan` log + reap) and extra shell-poll slack (`attempts -lt 10`, probe keeps strict 500 ms monotonic budget). Rebuilt & verified (`50` signed modules, schema-9, `cargo xtask verify-dvm` PASS).
  - **Budgeted UI/input scheduling isolation:** Repaired the `trace1` pinned-funding panic (`scheduling_runtime.rs:525`) and subsequent TLB timeouts by preserving context cap and pending refills on transfer to `USER_WORKLOAD_DOMAIN = 0x1_000` (transferring the executing pin, not a second admission). Removed all `TEMP_W14_TRACE` markers. `build/w14/img` is the broken pre-fix image; do not reuse.
  - **Composed wait (`RUSTOS_UI_COMPOSED_WAIT=1`) & `FramePacer`:** Verified no wake bug in `ui_wait.rs`/`ui_wake.rs`/`soft-hint-v2` (under `yield/50-{1,2,3}`, `c2w` p50/p99/max = **`44/98/121`**, **`44/85/113`**, **`45/138/240 µs`**, **0 >1 ms**, `c2c` **0 >16.7 ms**). Remaining rare 16.7 ms `c2w` spikes (e.g., `yield/0-1` `id=39, 106` `drains=2 events=2`) align with startup `cursor_mismatches` 15 ms phase-lock/coalescing and recover to `cm=0`.
  - **FAT / UDP tails (`build/w14/pg-yield`, `build/w14/vt-yield`, 3 pairs each, 6/6 accepted):** Removed FAT root symlink bypass regression (`services/vfsd/src/state_storage.rs`). `fat_rename` **`28.4 → 19.9 µs` (1.43×)**, `fat_rename_lfn_256` **`32.1 → 25.2 µs` (1.27×, max `2,176.6 → 100.1 µs`)**, `fat_create_close_unlink` **`51.9 → 47.3 µs` (1.10×)**, `udp_socket` **`44.1 → 34.6 µs` (1.28×)**, `udp_socket_bind_close` **`81.3 → 73.1 µs` (p99 `207.2 → 157.4`, max `869.6 → 262.3 µs`)**, `udp_socket_close` **`50.7 → 46.2 µs` (max `571.9 → 201.4 µs`)**, `getpid_control` **`0.852 → 0.541 µs` (1.57×)**.
  - **Debug port (`RDB1` 4 KiB page sink + batching):** Negotiated port `0xEA` `RDB1` page snapshot in `kernel/nucleus-core/src/debug/page_sink.rs` + `tools/cloud-hypervisor/debugcon-page.patch` (legacy `0xE9` kept for fallback and panic writer), run-based ASCII escaping, uniform 512 slots/CPU, bounded 32-record ready-snapshot batching, and adaptive worker wait. Milestone arrival lag: legacy `0xE9` fallback `0-1` **p50 222.0 / p99 702.1 ms (1,188 chunks)** → `RDB1` `yield` `0-{1,2,3}` **p50 1.95–2.31 / p99 15.8–41.1 ms (89–92 chunks, ~100× faster)**; `100-1` `control` **p50 562.2 / p99 1,679.8 ms** → `RDB1` **`2.83 / 22.9 ms` (~199× faster)** with **`dropped=0`, `discarded_bytes=0`** on every run.
  - **Verification:** `yield-ui` **445 pass / 0 fail**, `yield-vfs` **353 pass / 0 fail**, `netd` **207 pass / 0 fail**, `yield-pacer` **39 pass / 0 fail**, `frame_descriptor_ledger` **48 pass / 0 fail** (removed dead `api.rs::release_exclusive_data_prefix` wrapper and gated `anon_run.rs` method with `#[cfg(test)]`), signed `cargo xtask build`, and **`bash formal/verify-all.sh --profile pr` SEALED (`12/12` lanes, `artifacts=45`, `562 s`)** after fixing 4 stale/ambiguous anchors in `formal/implementation-mutations.tsv` (`charge-release-forgets-to-uncharge`, `scheduler-local-budget-cpu-mask-bypass`, `thread-reservation-mm-uid-bypass`, `ui-thread-boot-class-retention`; strict scan `BAD_ANCHORS: 0`). Live KVM: `dvmfix` (`gpu8`, `0-1`, `100-1/2/3`) **5/5 PASS** (`prime_us` 28–64 ms, `drop=0 disc=0 slow=0`); Chrome 4-vCPU `boot9` **PASS** (disposable `os.img` copy deleted, `0` `Error 11`/GPU/Network crash/`FATAL`, `xdg first configure acked surface=3 serial=11`, `completion-worker` admitted).
- **Open / unverified:**
  - Nightly uncached re-audit (`formal/verify-all.sh --profile nightly`) was not run. Note: doc-only updates made after sealing may require noting the sealed source hash was pre-doc-edit.
  - `yield/100-3` hit host-pressure noise in `ipcbench: uaccess-recovery post-fork-syscall-ticks 56980` (`dvmfix/100-3` passed cleanly); `yield/100-2` hit the pre-`abort_gpu_prime` GPU prime timeout (`dvmfix/100-{1,2,3}` all passed before `abort_gpu_prime` needed to trigger).
  - `FramePacer` `id=63 → 64` paradox explained: `FramePacer::accepted` sets `input = regular.max(started + 7.5 ms)` (1-frame lead when `retired == true`), so consecutive starts can be `< 15 ms` apart after a late frame; `observe_input` intentionally coalesces 1 frame (`merged=1`) to break periodic 3 ms phase-lock (`periodic_input_escapes_a_fixed_three_ms_phase_without_extra_submits`). `RUSTOS_UI_COMPOSED_WAIT` is now **default on** in `services/uiserver/build.rs` (`=0` selects forwarding-worker control).
  - `gui100` shows host-preemption `handoff_ns` tails (14–28 ms) under 16/16 host worker saturation; interactive Chrome login/cookie round-trip was not manually exercised.

## Wave 13 — Bug Fixes, `dev.scratch` Race & Formal Expansion, 2026-12-22

- **Fixed Chrome 4-vCPU `Error 11` / `Unable to map Index file` / GPU & Network service crashes:**
  - Root cause: `libs/storage-fat/src/lib.rs::flush_dirty_under_flush_mu` stole `dev.scratch` (`len=0`) across an unlocked `write_batch` IPC; concurrent `read_mapped_at` calls hit `libs/storage-core/src/file_io.rs:140` (`scratch.len() < block`), misreported as `RangeError::Stale` (`Error 11`).
  - Fix: Moved writeback packing buffer into `flush_mu: ParkMutex<Vec<u8>, FnPark>` (keeping `dev.scratch` block-sized strictly under `inner`), split `scratch.len() < block` to `RangeError::Budget`, and added concurrent mapped-read + `scratch.len() == 512` regression assertions in `decoupled_write_batch_releases_device_lock_and_preserves_concurrent_overwrites`.
  - Also fixed: pager deadline decoupled from 10 ms CPU period to 5 s bounded I/O budget (`pager.rs`, `hal_hooks.rs`); `storaged` AIMD + hysteresis (`read_engine.rs`); `runqueue.rs` seqlock odd fallback `(s | 1, 0)`; `huge.rs` `ORDERING:` window + `next_aligned_boundary` `shift == 0 || shift >= 64` guard; `dirty_cache.rs` `discard()` overflow guard; `vfsd/src/block.rs` bounded `EAGAIN` retry; `read_map.rs` holding `fs` across `admit_into`; `state_storage.rs` 3× `Stale` retry; DVM BAR2 `readq` dedup + deferred `service_app_export`; `uiserver/src/ui_wait.rs` one-shot kick error log; RC11 `SeqCst` fixes in `donation_ledger.rs:960` (and `w13_concurrency.rs:605` mirror) and `idle_poll.rs:143`.
  - Verified: `storage-core` (15), `storage-fat` (77 + `mutation_fuzz` + doctest), `kernel-mm --lib huge` (13), `w13_donation_class` Shuttle test, `cargo xtask build`, Chrome 4-vCPU `boot8` (`boot8_rc=0`, **0** `Error 11`, **0** `Unable to map Index file`, **0** `GPU process launch failed`, **0** `Network service crashed`, **0** `storaged errno=110`, **0** `FATAL`, `xdg first configure acked surface=3 serial=11`), and 8-vCPU `core_gui` × 3 (`ready_to_dequeue` **3/3 PASS**: `252/290`, `268/351`, `286/325 µs`, `0/128 ≥ 1 ms`; `UI CPU 1ms` **3/3 PASS**). See `docs/benchmarks/perf-wave-2026-12-20.md`.
- **Formal proof expansion (verified):**
  - herd7: +21 pairs (42 `.litmus` files) → `bash formal/run-herd.sh` PASS (`scenarios=45 atomic_edges=93 herd_litmus=102`).
  - Loom & Shuttle: 5 entries (8 proofs) upgraded to `loom+shuttle` + 14 new proofs (`lf_c.tsv`, `w13_concurrency.tsv`).
  - Kani: +11 `rustos-user-abi` harnesses (11/11 PASS) + 22 `w13_kani_*` harnesses in `formal/ring-proof-kernel/` (22/22 PASS, 0 failures, 2m 26s).
  - Registry & checks: `check-ring-proofs.py --compiled` PASS (`253 sources, 742 proofs: 192 Kani, 415 loom+shuttle, 37 loom-only, 41 shuttle-only, 57 exhaustive`); `check-rust-source-contracts.py` (1731 files, 0 warnings), `check-dispatch-source-contracts.py`, `cargo xtask formal-contracts check` (`models=162 flows=86 transitions=1051 witnesses=1629`), `ring3_provider_source_audit.py`, `check-concurrency-triangle.py`, `check-proof-index.py` all PASS.
- **Open / unverified:**
  - PR formal seal (`formal/verify-all.sh --profile pr`) and full `run-ring-proofs.sh` across all 742 proofs were not run.
  - `perf-gap` / `vfs-fsync-tail` / `gpu8` were not rerun post-Wave 13.
  - `RUSTOS_UI_COMPOSED_WAIT=1` stays opt-in pending diagnosis of `build/w12/composed/gui50-guest.log` `consume_to_work_start` jump (`45 → 1,748 µs p50`).
  - Remaining structural tails: DVM shared-memory completion ring redesign (~298–336 µs post-submit gap), `gui100` preemption noise, `fat_getdents_16_16384` tail, `udp_socket_close`/`bind_close` idle max.
  - Pre-existing dead-code warning in `kernel/mm/src/memory/phys/frame_descriptor_ledger/api.rs:204` (`release_exclusive_data_prefix`).
  - Interactive Chrome login/cookie round-trip in the live GUI window was not manually exercised.

## FAT32 symlinks & persistent Chrome profile, 2026-12-22

- **Root cause:** The user's `~/.local/share/rustos-disks/os.img` Chrome entry
  (`C:\apps\chrome\app.tsv`) passed `--user-data-dir=/tmp/chrome-profile`
  (tmpfs), and `libs/storage-fat` had `supports_symlinks: false`
  (`SingletonLock` failed with `EOPNOTSUPP`).
- **Implemented:** General persistent FAT32 symlinks (`SYSTEM`-attributed
  `!<symlink>\0<target>` files, zero I/O for non-`SYSTEM` entries) across
  `vendor/rust-fatfs/src/{dir_entry,file}.rs`,
  `libs/storage-fat/src/fs_volume.rs`, and
  `services/vfsd/src/{state_files,mount_table}.rs`. Fixed a regression in
  `services/vfsd/src/state_storage.rs::resolve_path_follow` where enabling
  `supports_symlinks` on the root FAT mount caused virtual paths (`/dev/*`,
  `/proc/*`, `/sys/*`) and mountless carrier parents (`/partitions`, `/drives`)
  to return `ENOENT` (fixing Chrome child `Failed to open /dev/null` and all 9
  `chromeprobe: fileops.stat-directory-tail` checks). Removed
  `--user-data-dir=/tmp/chrome-profile|` from real
  `~/.local/share/rustos-disks/os.img` (`1609→1573` bytes,
  `sha256=cb95f572429d7d72`; backup at `build/chrome-persist-test/app.tsv.orig`;
  `/partitions/C/home/Downloads` intact) and from
  `apps/chrome/{app.tsv.example,RUSTOS.package.toml.example,README.md}` and
  `docs/ai/disk-layout-redesign.md`.
- **Verified:** `cargo test -p storage-fat` (75 pass),
  `cargo test -p vfsd --lib` (352 pass, 1 ignored), `cargo xtask build`,
  1-vCPU `kvm-smoke --chrome-compat-probe` (all 515 checks pass), and two
  consecutive 4-vCPU `--dvm-gpu-rpc --launch-desktop chrome.desktop` boots on a
  disposable copy of `os.img` (Boot 1 created `Singleton*` symlinks,
  `Local State`, `Default/{History,Web Data,Login Data,Preferences,...}`; Boot 2
  replaced `SingletonCookie`, preserved `Default/{Preferences,History,Web Data,Login Data}`
  byte-for-byte with identical SHA-256, and reached `xdg first configure acked`
  on `surface=3`).
- **Observed / unverified:** During the 4-vCPU boot bursts without
  `--dvm-network-shmem`, `storaged` logged transient `dvm read rejected errno=110`
  causing Chrome `Network service` / `libEGL` `EAGAIN` retries and two
  `Unable to map Index file` errors on Boot 2 (GPU process recovered and Chrome
  stayed alive 15 s on both boots). PR formal profile is unsealed; interactive
  login/cookie round-trip in the live GUI window was not manually exercised.
  A full `perf-gap` run after enabling FAT32 `supports_symlinks` has not yet
  been done.

## Linux-gap Phase 1 + Phase 2 + Wave 3, 2026-12-20

Shared checkout, no new worktrees. Full signed build, 1-vCPU smoke, DVM
`rebuild-display` (50 signed modules, schema-9), and 8-vCPU Cloud Hypervisor
benchmarks recorded in [perf-wave-2026-12-20.md](../benchmarks/perf-wave-2026-12-20.md)
(`build/w2/` and `build/w3/`). No PR formal seal yet.
- **netd socket lifecycle & data path:** Fixed the `tcp_stock` test SIGSEGV
  root cause (double `munmap` in `sharding_tests.rs`, plus re-entrant
  `OnceLock` init; 25/25 multi-threaded runs clean). Added `Listen` socket
  recycling (`MAX_STOCK = 16`), kernel-direct `NetPolicy`-gated Job charge/release
  broker ops (`0x8025`/`0x8026`) with O(1) `session_index.rs`, inline RPC
  `socket()`/`accept()` (ICMP stays pooled), and synchronous `fuse_local_streams()`.
  Results: `udp_socket` 174/2609 → 41–46/110–122 µs; `tcp_socket` 157/3026 →
  39–45/79–159 µs; `tcp_listen` 157/1368 → 40–51/117–139 µs; `tcp_stream`
  98/176 → 283–286 MiB/s; `tcp_rr` mean/p99 73/3119 → 17–19/54–62 µs.
  (`w3` `udp_burst` saw 1541/2000; `w2` was 2000/2000.)
- **vfsd / FAT / storaged / tmpfs:** Decoupled **both** `barrier_fn` and
  `write_batch_fn` (`flush_mu` + per-block `slot_gen` in `DirtyCache` +
  `PageInvalidations`) from `FatVolume::fs` and `DeviceCell::inner`.
  Same-volume `open_mixed` p50/p99: sweep 18.9 ms → w1 128/4839 → w2 574/960 →
  **w3 76.7/560.6 µs**; cross-ns 28.3 ms → **67–73/196–275 µs (8/8 boots ok)**.
  `fat_inotify_create_delivery` 35.8/99.5 → 28.6–29.2/52–99 µs. Implemented
  `kernel_vfs/inotify.rs` (`tmp_inotify_create_delivery` **2.0–2.1 µs**) and
  `MM_BROKER_OP_TMPFS_EXEC_SNAPSHOT = 14` (`launch-entry` `/tmp` **256/256 PASS**).
  `storaged` read-ahead `INITIAL_DEPTH` 4→8, `TOP_UP_BATCH_LIMIT` 12→16,
  stack write-pipeline array, zero-copy single-slice `flush_dirty()`.
- **IPC `fast_frame` wake race (`vfstail error=110`):** Fixed missing
  arm/recheck between `arm_reply_deadline_waiter` and
  `commit_fast_ipc_call_handoff_*` in `ipc_ops.rs` (`observe_inline_reply` +
  `take_inline_reply`); enhanced `reply_diagnostic` atomically for slab and
  virtual fast frames. 8/8 cross-ns boots passed with zero `ETIMEDOUT`.
  (Note: R-2's history lacked `'r'`; if it ever recurs, add refusal logging on
  `irq.rs:1041` / `ipc_lane.rs:331`.)
- **Scheduler wake latency:** Added bounded adaptive pre-HLT polling
  (`idle_poll.rs`, SeqCst Dekker mask, host-preemption collapse) wired into
  `multitask/mod.rs::idle_wait_iteration()`; removed duplicate remote-idle
  `request_target_reschedule`; eliminated false sharing in `dispatch_policy`
  / `maintenance`; removed IRQ-masked `Vec` alloc in `deferred_wake`.
  Dispatch source contracts passed.
- **fork / COW / mremap:** Hoisted `PROC_FORK_FLAG_NONBLOCKING` /
  `PROC_FORK_STATUS_WOULD_BLOCK` to `rustos-user-abi`; inline fork in `procd`
  receiver with `unclaim` + fused `reply_recv_with_sender`; `LeafTableCache`,
  raw PT scan, `covers_span`, `dst_exclusive` + `rekey_data_leaf_run` (128-batch)
  in `relocation.rs`; `SHARED_ALIAS_RUN_MAX` 64→256, root-coalesced
  `publish_shared_alias_run`, batched `claim_mapping_run`.
  `fork-handoff` leader/nonleader p99 3811/2726 → **639/649 µs**;
  `cow-fork` 4 KiB unt 516/4174 → **365/1941 µs**, 16 MiB res p99 9047 → **1659 µs**.
- **GUI / GPU:** Parallel disjoint `TRANSFER_COPY` with strict per-context FIFO
  barriers in `rustos-dvm-gpu-rpc.c` (rebuilt & signed), zero-bounce
  `submit_with_fill`/`wait_with_consume` removing `ShadowScratch`, pipelined
  `EXECBUFFER` behind uploads, immediate `uiserver` input drains.
  `virtgpu` 1024² upload **2.24 → 1.08 ms**, read **3.00 → 1.49 ms** (17/17 PASS).
  `core_gui` `consume_to_completion` p99 **74.06 → 14.10 ms** (max 15.20 ms),
  `input handoff` p99 **14.75 → 5.04 ms**, UI CPU 1 ms target **PASS**.
- **Wave 4 top-3 tail pass (`#2 → #1 → #3`) + input latency (`build/w4/`):**
  - `#2 cow-fork`: `huge_next_block` rewind on freed 2 MiB blocks (`phys.rs`),
    removed redundant `PROCD_OP_WAIT4` hop (`syscalld_ops.rs`), fixed
    `claim_mapping_run` ABA-cycle walk guard (`frame_descriptor_ledger.rs`).
    `16 MiB unt` sweep p50/p99/max 13.4/86.9/137.2 → **0.77/2.54/7.89 ms**;
    `16 MiB unt` return max 61.8 → **2.81 ms**; `4 KiB unt` p99/max
    1,942/9,675 → **822/896 µs**.
  - `#1 netd`: added `udp_stock` (336 KiB recycling, 8-thread stress 5/5),
    `suppress_local_work_wake()` on bind/migrate/close, moved `udp_rx` attach
    and `sync_udp_port_routes` out of `directory.write`/`ports.lock`, added
    `last_route` cache. `udp_bind` 80.0/178.2 → **36.1/90.7 µs**;
    `udp_socket_bind_close` 153.0/489.2/750.2 → **114.8/307.1/531.4 µs**;
    `tcp_listen` 51.2/139.1 → **39.6/106.4 µs**; `tcp_socket` p99 159.4 →
    **111.7 µs**.
  - `#3 vfsd/FAT`: moved `drain_dirty_all` + `flush_shared_entry_data` onto
    `fsync-worker` via `DRAIN_GATE -> VFS_STORAGE`; collapsed warm FAT
    `open_prepare` to 1 `device.lock()` (`open_dir_and_lookup_warm`).
    `fat_create_close_unlink` p99/max 154/457 → **73.5/110.5 µs**;
    `fat_getdents_16_1024` p99/max 77.2/2,562 → **50.8/193.6 µs**;
    `tmp_inotify` p99/max 5.9/446 → **2.4/19.4 µs**; cross-ns `open_idle`
    14.9/44.8 → **11.5/35.5 µs**.
  - Input latency: `core_gui` 8 vCPU (3 boots) `ready_to_dequeue` p50
    `108–119 µs`, p95 `217–562 µs`, p99 **`0.61 / 6.30 / 10.02 ms`**, max
    **`10.4–16.6 ms`** (1–5/128 ≥ 1 ms); `consume_to_completion` p99
    `14.8–20.9 ms`; `UI CPU` p99 `206–371 µs` (3/3 PASS). `winmsg-probe`
    8 vCPU warm **`70.5 / 223.6 / 2,413.8 µs`** (18 tails), 1 vCPU warm
    **`56.0 / 108.5 / 1,437.9 µs`** (6 tails; quiesce 513 ms).
- **Wave 5 `uiserver` input tail + `vfsd` fast paths + formal cleanup (`build/w5/`):**
  - `uiserver`: `promote_for_scene()` skips redundant invalidation when
    scale/layout/tz/ASCII match; `DesktopChromeBuild` & `PendingDesktopPatch`
    time-slice 64 rows per turn only when `!input_events.has_pending()`.
    `core_gui` 8 vCPU × 3 consecutive boots: `ready_to_dequeue` p99/max
    **`231/341 µs` (0/128 PASS)**, **`273/3,745 µs` (1/128 PASS)**,
    **`3,365/9,005 µs` (2/128 FAIL)** — all `ui assets loaded` (`id=10..11`)
    spikes eliminated; remaining 1–2 spikes sit on the initial
    `desktop background ready` `full_rebuild`. `uiserver` tests: 435/435.
  - `vfsd`: lock-free `DIRTY_KEYS_COUNT`/`DIRTY_RETIRE_SEQ`/`DIRTY_VERIFIED_SEQ`
    skips empty `DRAIN_GATE`/`OP_DRAIN_DIRTY`; `SHARED_PATH_FILES_ACTIVE` skips
    spinlock when no `MAP_SHARED` backing exists; `invalidate_subtree_caches`
    skips empty `descendant_keys()`. Same-vol `open_mixed` p99 **1,078 → 260 µs**,
    cross-ns **463 → 238 µs**, `fat_rename` p99 **107 → 45 µs**,
    `udp_socket_bind_close` **106/207/289 µs**.
  - Formal/docs: `ring3_provider_source_audit.py` **0 mismatches (PASS)**;
    `check-dispatch-source-contracts.py` **PASS**; `formal-contracts`
    regenerated & **PASS**; `implementation-mutations.tsv:846` &
    `run-source-conformance.sh:2839` updated to `netd-lifecycle-icmp-inline`;
    `docs/ai/abi/core.md` updated.
- **Wave 6 final tail/max hunt (`build/w6/`, 16/16 gates `rc=0`):**
  - GPU: `AdaptivePoll` + single-lock `try_take_settled` + `fence_status_take`
    (`dvm_gpu_rpc.rs`), eliminated 8-worker thundering herd, added
    `fence_complete_if_signaled()`, 50 µs post-burst DVM poll, stack buffers in
    `op_execbuffer` (`rustos-dvm-gpu-rpc.c`, rebuilt & verified).
    `upload` 64² p99/max 2,675/3,275 → **468/484 µs**; `clear` 64² 4,089/4,131 →
    **661/866 µs**; `read` 1024² **1,384/1,858/1,923 µs** (was 8,166/9,213);
    `virtgpu-profile` `wait` max 2,028–2,391 → **200–231 µs (10.3×)**.
    *(1 outlier: `copy` 64² max 13.1 ms; `upload` 1024² p99 3.1 ms.)*
  - `uiserver`: `display_has_submitted()` closes the Run 3 second
    `desktop background ready` race; `ui_wake.rs` `TEST-HARNESS:` tags added.
    `core_gui` 8 vCPU × 3 consecutive boots: **`3/3 PASS (< 1 ms)`** —
    p99/max **`374/1,884 µs` (1/128)**, **`372/821 µs` (0/128)**,
    **`256/287 µs` (0/128)**.
  - `netd` & `vfsd`: coalesced `StockState { ready, urgent }` (`REFILL_COALESCE`
    2 ms) stops runaway 12–24 MiB `tcp_stock`/`udp_stock` refill loops; cached
    `SYS_getpid` in `direct_broker_release`; `has_pending_unlink` fast check in
    `visit_directory`; skip `path_metadata` on `O_CREAT|O_EXCL`.
    `udp_socket_bind_close` **85.9/143.8/238.9 µs**; `tcp_socket`
    **37.9/81.5/138.4 µs**; `tcp_socket_listen_close` p99 **1,370 → 241 µs**;
    `fat_getdents_16_1024` p99/max **52.6/2,037 → 23.9/209 µs**; same-vol
    `open_mixed` p99 **260 → 184 µs**.
  - All source/contract checks green: **`check-rust-source-contracts.py`
    `rc=0` (1,726 files)**, `check-dispatch-source-contracts.py` `rc=0`,
    `ring3_provider_source_audit.py` `rc=0`, `formal-contracts check` `rc=0`.
- **Wave 7 structural fixes (`#1 /dev/shm`, `#2 vfsd/procd`, `#3 netd/VFS floor`) + GPU tails (`build/w7/`):**
  - `#1 /dev/shm`: unified `/dev/shm` under Ring 0 `kernel_vfs::tmpfs` and
    `/dev/{null,zero,full,random,urandom}` under `vfsd`; fixed `..` escaping
    remote subtrees and `trailing_slash` on `/..`. `chrome-compat-probe` PASS.
    `vfs-fsync-tail-cross-namespace` now hits Ring 0 `/dev/shm` (`2.0/4.4 µs`
    idle, `7.8/28.6 µs` mixed) until a replacement writable `vfsd` tmpfs exists.
  - `#2 vfsd/procd`: added `cold_meta_lane.rs` (`GETDENTS64`/`STATX`/`NEWFSTATAT`
    switched to `ReplyAuthority::Detachable` in `ipc_helpers.rs` after catching
    `cold meta reply refused errno=1` in initial w7 boot); `vfs_openat(O_CREAT)`
    watched FAT `4 locks/4 lookups → 1/1`; warm `open_idle` `2 → 1`; `procd`
    deduped `monotonic_nanos()` & `FORKS_IN_FLIGHT_COUNT`.
    **Wins:** `fat_create_close_unlink` p99/max `149/366 → 83/120 µs`,
    `fat_inotify` `29.4/119/366 → 25.8/79/177 µs`.
    **Trade-off:** `Detachable` queued transport regressed warm `fat_getdents_16_1024`
    `15.9/23.9 → 36.8/114.7 µs` and `256_1024` `102.6/249.3 → 220.8/538.5 µs`
    (revisit keeping warm hits on `ReceiveThread` rendezvous).
  - `#3 netd + GPU`: `EntropyBatch` (64× CSPRNG words, `write_volatile` wipe),
    removed dup `SYS_CLOCK_GETTIME`/`locate_socket`, un-nested
    `PROCESS_TABLE.lock()` from `NET_DIRECT_CHARGE_NONCE.lock()`; fixed
    `AdaptivePoll` decay, `submit_with_fill_policy()` latent 20 ms lost-wake
    (`sleep_slice(|| false)`), batched DVM `OFF_REQ_CONSUMER` `sfence` (16×).
    `net8`: `tcp_stream` **301 MiB/s**, `tcp_stream_blocking` **305 MiB/s**
    (`gaps=0`, `max_gap=430 µs`), `tcp_rr` **16/15/33/80 µs**, `dvm_tcp` down
    **49.3 ms**. GPU: `copy` 1024² **251/370/373 µs** (`1.7×` Native), `copy`
    64² p99 `12,931 → 397 µs`, `clear` 1024² **267/323/417 µs** (beats Native
    p99 `395 µs`), `read` 64²/512² **322/540 µs**.
  - `ring3_provider_source_audit.py` anchor updated for `publish_open_handle_inner`.
- **Wave 8 regression fix + unused-code cleanup (`build/w8/`, 11/11 gates `rc=0`):**
  - Reverted `GETDENTS64`/`STATX`/`NEWFSTATAT` back to `ReceiveThread`
    rendezvous (`vfs_reply_authority` returns `Detachable` only for
    `VFS_IPC_OP_FSYNC`) and deleted `cold_meta_lane.rs` + its hooks.
  - Removed dead `VirtualDevKind` (`kernel_vfs/mod.rs`, `virtual_fs.rs`),
    `MOUNT_DEV`/`CharDevice` (`kernel_vfs/types.rs`), `LINUX_ENOENT`
    (`inotify.rs`), `try_submit_with_fill_for_generation` (`dvm_gpu_rpc.rs`),
    `ProcdControlOp::Wait4`/`new_procd_wait4_request`/`call_vfs_path_status`
    (`ipc_helpers.rs`), unused `PROCD_OP_WAIT4` import (`linux.rs`), and
    narrowed `is_polling` to `#[cfg(test)]` (`idle_poll.rs`).
  - Kept `vfsd::mount_table::TMPFS_MOUNTS` (still referenced by
    `state_checkpoint.rs::is_volatile_mount_path`, `proc_fs.rs::format_mounts`,
    `loaderd` fallback, and `vfsd` tests). Note latent quota drift: `vfsd`
    `64/64/16 MiB` vs `kernel_vfs` `128/256/16 MiB`.
  - All-time records: `fat_getdents_16_1024` **`15.8/24.4 µs`**,
    `fat_getdents_256_1024` **`100.5/135.3 µs`**, `fat_rename`
    **`25.5/38.5 µs`**, `fat_create_close_unlink` **`47.4/71.6 µs`**,
    `tmp_inotify` **`2.2/2.5/8.6 µs`**, `udp_socket_bind_close`
    **`83.2/132.9/155.4 µs`**, `tcp_socket_listen_close`
    **`135.1/223.1/250.5 µs`**, same-vol `open_mixed` p99 **`182.5 µs`**.
  - `chrome-compat-probe` PASS; all 4 source/formal contract checks `rc=0`.
- **Wave 9 non-diagnostic log cleanup (`build/w9/`, 15/15 gates `rc=0`):**
  - Removed `uiserver` per-frame/per-callback chatter (10 files, 434/434 tests),
    `virtgpu-render: EXECBUFFER output fence returned`, `pager-file: faults=...`
    + dead `LAZY_*` / `note_lazy_*` helpers (`library_cache.rs` + 4 callers),
    `rootd`/`loaderd`/`snapshot_worker` boot chatter; deduplicated
    `runtimed: profile root=` per `uid`; gated `vfsd: executable snapshot phases`
    on `status != 0 || total_us >= 50_000` (`// timing(pace):`). Preserved all
    acceptance markers and `kernel-ibt`.
  - Log sizes (zero removed markers remaining): `pg/R-1.debug.log`
    `895→786` lines (`-12.2%/-8.1%`), `vt/R-1.debug.log` `892→782`
    (`-12.3%/-7.9%`), `gpu/debugcon.log` `951→829` (`-12.8%/-7.8%`),
    `core_gui` `guest.log` `1,284→1,046` (`-18.5%/-15.8%`).
  - `smoke1`, `gpu8` (17/17 PASS), `core_gui8` **3/3 PASS** (`ready_to_dequeue`
    p99 `388/212/483 µs`, `UI CPU 1ms` 0/128), `chrome8` PASS, all 4 contract
    checks `rc=0`. Note: steady-state `user-debug` uses the deferred ring
    (background `rep outsb` port `0xE9`), and `w9` `getpid_control` shifted
    `0.531→0.321 µs` (**0.60×**) from host `amd-pstate-epp` (`powersave`) clock
    scaling, so raw `perf-gap` drops are dominated by CPU frequency, not logging.
- **Wave 10 tail work (`build/w10/`):** `opt/pg` 6 complete alternating
  Wave 9 pairs, TCP listen/close p99 624→296 µs and 16 MiB discard 668→568 µs.
  `trace/pg` is diagnostic only. `final/` adds inline readiness batches and
  FAT cookie seeks/mount routing reuse. Rejected `q3`, `balanced`, `release`
  handoff trials and `seeded` cold GPU slicing. `retained` is the signed
  pre-redesign control. `turn` implements v12 epoch-bounded final release:
  previous ACKs and new CLOSEs in one RPC. `pipeline` adds netd transfer
  handoff after publication. `flow` also suppresses producer acceleration
  when unclaimed final CLOSEs are queued. `wave10/` measured `flow`, not
  the final image. **Current: `shared/img`** unifies register, byte-service,
  timed and descriptor publication. Only an exact unpublished rejection can
  authorize queue retry. No new direct-switch authority. See the [final paired
  results](../benchmarks/perf-wave-2026-12-20.md#shared-publication--final-comparison).
  Wave 9 → shared (6 ordinary pairs): discard p99/max 602/6366→393/1047 µs;
  TCP create 92/289→84/153; UDP create 78/138→94/184; listen/close
  234/3877→237/2345. At 50%/100% pressure (3 pairs each) discard p99 improved
  6/6, TCP listen/close worsened 5/6. FAT and mixed fsync split by topology.
  Keep clocks, per-boot tails and separate profiles; no blanket acceptance.
  `shared/contracts.log`: workspace, cost, provider, dispatch, source, selftest,
  ring registry and native witnesses passed. 82 routed TLC cache hits (prior
  `wave10` 34 fresh/48 hits); batch-specific guarantees are native, not a new
  TLC refinement. Seven focused mutants killed then reused. No PR seal.
- **Unresolved GUI startup / handoff**: `shared/gui100.log` failed at 160 s
  without DVM GPU/bootstrap or network readiness. RustOS observed DVM block;
  mandatory GPU wait timed out, then surface EINVAL and launch EAGAIN after
  repeated respawns. See `shared/gui100-{failure-summary.json,guest.log}`.
  The original DVM serial was overwritten by the next run; archive both logs
  before another boot if this recurs. `shared/gui/bench2.log` independently
  missed `ipcbench: end` (post-fork getpid 93488 ticks vs 20000; copyout
  already passed). `shared-recheck` collected all three ordinary boots and
  100% stress without a waiver. Four valid ordinary boots passed UI CPU but
  failed completion ratios. Full-pressure handoff p99/max 116/117 ms, worst
  116.984 ms after input prep. Correlate scheduler run delay with present,
  not just ioctl CPU. Keep the readiness and post-fork gates intact.
- **Open / unverified:** full PR formal seal (`formal/verify-all.sh --profile pr`);
  `diskbench` rerun; host `amd-pstate-epp` (`powersave`) governor pinning for
  `memory()`/`core_*` matched Linux runs; align `vfsd` vs `kernel_vfs` tmpfs
  quotas (64/64/16 vs 128/256/16 MiB); `udp_socket` max outlier (3.87 ms in w8);
  `w9` `tcp_socket_listen_close` p99 spikes (`R-2` 4.39 ms, `R-3` 1.85 ms vs
  `R-1` 167 µs) and `discard_resident_16384K` `R-2` max 21.7 ms.
- **Wave 12 + 12b tail fixes (`build/w12/`, `build/w12/composed/`, `build/w12b/`, 2026-12-21):**
  Continuing Wave 11 (`build/w11/regions/`). Verified `repair/gui100` panics
  (`0x70` = `lean_acquire.rs:112` at pre-fix `ipc_handoff.rs:368`; `0x509` =
  `tlb_shootdown.rs:1289` secondary watchdog after halted panic CPU). Emitted
  `tlb-ack-liveness-timeout` directly to port `0xE9`. See
  [Wave 12 results](../benchmarks/perf-wave-2026-12-20.md#wave-12--12b--cross-subsystem-tail-fixes-2026-12-21).
  - **GUI/DVM:** tight `cursor_raster_bounds` + 1 px halo in `gpu_cursor_layer`
    (`repair_pixels` **48,391 → 9,991 px**), cached `u_source` uniform.
    `gpu_completion_worker` (`evidence.rs:504`, `RLIMIT_RTTIME`) and
    `uiserver-input-reader` demotion (`V5-UI-CLASS-010`) kept intact.
    `RUSTOS_UI_COMPOSED_WAIT=1` (`build/w12/composed/`, all 5 boots emitted
    all 3 markers): ordinary `ready_to_dequeue` **3/3 PASS (0/128 >1 ms,
    p99/max 268/277, 285/326, 579/884 µs)**; `consume_to_completion` p99
    `2,833/2,804/2,837 →` **`2,274/2,171/2,468 µs`**; `gui100` gap p50
    `1,186 → 678 µs` (`>1 ms` `73 → 54`). Remains opt-in pending multi-boot
    `gui100` check. Note `cargo xtask bench --suite core_gui` rebuilds
    `uiserver` without `RUSTOS_UI_COMPOSED_WAIT=1` unless set in env.
  - **MM (`discard_resident_16384K`):** dropped `flushed_mutation` immediately
    after `flush_for_reclaim()`, lock-free `try_exclusive_data_is_owned`,
    per-PT preflight walk + lazy `Vec::with_capacity`, `DeferredDataRelease`
    (1× `fetch_sub` + 1× `charge::uncharge`), `RECLAIM_BULK_CAP = 1024` (32 → 4
    `PHYS_POOL` locks), direct 2 MiB huge-page unmap (`remove_table`).
    `w12/pg` **264.0/401.5/25,344.4 → 232.4/341.9/422.1 µs** (all 6 boots
    ≤ 422 µs); `w12b/pg` **275.5/656.6 → 219.2/426.8 µs (6/6 lower p99)**;
    `w12b/pressure50` **193.8/422.4/588.6 µs** (vs `331.9/1,068.5/3,584.5`).
  - **VFS/FAT:** fixed `vfs_unlinkat` drain-retry missing `check_parent` +
    rollback + inotify recheck; skipped redundant `FatVolume::lock_fs()` on
    non-POSIX rename/unlink; `unlink_path_with_drain` uses
    `resolve_mount_for_read`; `rename_detailed` + `NegativeAncestorFilter`
    (512-bit) skip subtree `BTreeMap` scans for regular files;
    `pending_unlink_count` + `visit_merged_borrowed`; `O(log n)`
    `short_alias` removal in `storage-fat`; per-volume `RENAMEAT2` `Scope` in
    `vfs_attr_coherence.rs`. `w12b/pg`: `fat_rename_lfn_256` **6/6** (`82.7 →
    50.5 µs`), `fat_create_close_unlink` **5/6** (`46.8 → 41.0 µs` p50),
    `fat_getdents_256_1024` **4/6** (`max 1,061 → 619 µs`).
  - **netd + `netd_refs`:** `tcp_stock::try_take()` non-allocating RX arm +
    `needs_arm` deferred off-lock refill + fixed `Closed`-with-remote backlog
    count + `TARGET` 16→8; Shard 0 wake suppression + single-lock `listen()`;
    batched `ref_replay_log()` locks in `service_ref_batch_in`; `SmallVec` in
    `socket_lifecycle.rs`; `closes.len() < 8` (`w12`) swept `pressure100`
    3/3 on all 7 socket metrics but regressed `udp_socket_close`/`bind_close`
    0/6 at idle; **final `w12b` uses `closes.len() < 2`**: `udp_socket_close`
    0/6→**3/6** (`w12` 168.2→**141.0 µs**; `pressure50` 0/3→**2/3**, max
    `6,860→140.7 µs`), `udp_socket_bind_close` 0/6→**3/6** (`249.3→173.9 µs`,
    beats B `205.7`), `tcp_listen` **5/6** (`26.5/93.7 µs`; `pressure100`
    **31.0/1,567 µs**, 3/3).
  - **Verified:** unit tests **1,350 passed, 0 failed** (`kernel-mm` 261,
    `netd` 206, `storage-fat` 75, `uiserver` 439, `vfsd` 353, `netd_refs` 11,
    `vfs_attr_coherence` 5); `dvm-plan`, `dvm-timeout-tests`,
    `rebuild-display`, `verify-dvm`, signed builds, `smoke1`, `net8`, `gpu8`,
    and all 5 source/formal contracts (`rust`, `dispatch`, `provider-audit`,
    `perf`, `formal-contracts check`) `rc=0`.
  - **Remaining structural items:** DVM `gpu_completion_worker`
    `SOCK_SEQPACKET` + sysfs `pwrite` hop (needs shared-memory completion ring
    to cut `gap` below ~300 µs p50 / 1–1.5 ms p99); `vfsd` and
    `uiserver-input-reader` `class=user` demotion contracts under 100% CPU
    pressure; absence of a real VirtIO-GPU cursor plane (irreducible
    `dvm_render_wall` floor); Ring 3 per-socket `directory.with_write`/Job RPC
    floor vs Linux; `handle_kernel_panic` sibling stop-IPI; unsealed PR formal
    profile.

## Fork/COW and relocation, 2026-12-20

- `build/verify/cow20/control` is the signed *post-sweep* control, not HEAD.
  The `receipt` cohort passed 27 boots, but forced parent rescheduling
  regressed resident 16 MiB return 3.03→7.85 ms. `parent` removed that nudge;
  control B-3 hit stage 25 / ETIMEDOUT (probe exit 3), so no cohort claim.
- Caller-held fork receipt, private COW journal, anonymous address reuse and
  PT-span relocation are wired. `settle` COW also lost B-3 to stage 25.
  Fresh `confirm-cow-fork` passed all nine boots. Resident 16 MiB fork return
  p50/p99 2.81/11.99→0.87/3.40 ms, sweep essentially flat 6.92→7.01 ms.
  Use `settle-fork-handoff`, `settle-mremap` and `settle-mremap-crowded` for
  the other three complete cohorts. Do not infer cancellation coverage from
  successful forks. [Details](../benchmarks/cow-2026-12-20.md).
- Core Linux comparator now checks actual PID1 affinity, CH identity, and
  sealed log/metadata. Use `PERF_GAP_LINUX_KERNEL` for CH SMP. The 3%
  anchor and 1.5× state gates remain unchanged. Matched CH still failed
  CPUID 6840/6520 (syscalls), 6840/6560 (lifecycle). Three `core_state`
  runs failed once at fork IPC and twice at the pre-fork null check.
- Signed build, 1-vCPU COW smoke, static source conformance, `xtask check`,
  cost, formal contract check and native batch (757 tests), 7 ledger Loom
  tests and the registry passed. The generated allocator proof harness
  still emits unrelated E0133 warnings. Full PR seal and hardware checks
  not run. `build/verify/cow20/` holds reports and task logs.

## Performance sweep and HEAD review, 2026-12-20

- Control a7b4e30f, signed inputs and host receipts in `build/verify/sweep1220/`;
  raw CH guests in `build/sw20/`. First pass: 18/19 paired guest runners
  exited cleanly; Linux serial, not the originally empty `.samples` derivatives,
  supplied the local poll, wait, rights and memory summaries. `socket-ab` B-2
  failed trace binding during an edit; exclude the whole pair.
- `launch-entry` fails at `execve` (vfsd snapshot open errno 95), while
  `launch-entry-fat` completes. `perf-gap` reports tmpfs inotify errno 2.
  The local compat tmpfs and vfsd namespace do not share inode identity.
  Need an authoritative snapshot and watch bridge with mount/permission,
  mutation and lifetime validation, not a retry on a different file system.
- Mixed-phase p99 on `vfs-fsync-tail-cross-namespace`: foreground open
  28.33 ms vs Linux 10.51 us; fsync 28.66 ms vs 1.43 ms. Separate VFS
  request serialization from media cost before changing barrier ordering.
- Implemented concrete IPv4 binding projection, quiet already-initialized
  unbound creates, sub-ms raw waits, epoll quota/rotation, process lifetime,
  restart, USER/timer and receipt corrections. Netd retries close during
  shard migration; prepare data stacks and seed ports **after** endpoint
  registration (entropy requires NetPolicy) but before releasing workers.
  Pre-registration seeding failed boot and was discarded. Removed the
  experimental suppression of final-close notifications.
- [Sweep results](../benchmarks/sweep-2026-12-20.md): use `socket-last` and
  `wait-last`, not the first candidate, for the retained implementation.
  Three paired boots each: TCP/UDP getsockname 0.72/0.85 µs; 50 µs waits
  81–91 µs. Creation medians did not reproduce the early improvement.
  Profile Job RPC/shard install with clock controls. USER handoff p99
  1946 µs vs host Wine 34.7 µs warrants the phase trace, not policy tuning.
- All 13 core suites exercised. 11 CPUID comparisons rejected, GUI handoff
  p99 failed, `core_state` still fails before fork (760→1200 ticks). Both
  component runs, local downloads, FAT clones, wait/Win32 probes, 11 native
  microbenchmarks, signed build and 1-vCPU network smoke passed. Check
  individual stage logs, not just wrapper exits. No public HTTP run,
  PR-profile seal or hardware qualification.

## GUI wake regression and input stutter, 2026-12-19

- Preserve the unified soft-hint wake experiment, with the existing GPU
  listener still the default. The retired eventfd design is not the experiment.
  Same signed kernel, netd and hardware profile; producer wake-cost profiling off.
- At 8 vCPU, A→B completion p99/max (ms) for four exact 128-frame pairs:
  37.163/44.408 → 13.613/13.724; 38.712/49.666 → 124.567/126.971;
  491.675/634.961 → 51.270/59.742; 343.503/347.886 → 46.226/49.391.
- The benchmark CLI caps at 8 vCPU. At 16, the signed KVM smoke entry point
  used the same GUI probe/markers; CPUs 0–15 reported online in all four
  boots. Completion p99/max (ms): 58.776/60.652 → 34.459/35.543, and
  56.437/62.175 → 60.684/63.320. Handoff p99 regressed in both pairs
  (82.190 → 106.418, 49.756 → 103.098 ms). Keep the opt-in, not a default
  promotion. The worst stalls are not exclusive to the new software hint.
- Exact baseline `RG-A3` tail: frame 30 (input 13) spent 485.274 ms after
  submit, with a matching DVM render interval of 484.589 ms. Frame 31
  (input 14, max 634.961 ms) started 166 us after frame 30 completion was
  observed; 476.493 of 476.659 ms before work overlapped frame 30 in flight.
  Frame 31 had its own 156.751-ms DVM render interval. This is not a physical
  scanout result or evidence of equivalent GPU execution time.
- `tools/bench/summarize-input-tail.py --show-tail --require-dvm --include-handoff`
  joins p99 and max to exact receipts. `RG-A4`, `Q16B1` and `Q16A2` had
  complete primary frame/handoff cohorts and missing auxiliary DVM receipts;
  do not summarize a partial DVM phase distribution.
- Raw private cohorts are under `build/r3p/evidence/` (`RG-*`, `Q16*`).

## DVM GPU execution and pointer ownership

- The CPU-to-GPU pipeline is a separate bottleneck from RustOS wake signaling.
  In the 16-vCPU signed fence lab, with the same opt-in uiserver in both
  arms, a host fence took 111.128 ms: 111.046 ms in command/fence creation,
  44 us to the callback and 37 us from callback to the used reply. Another
  took 85.416 ms, including 85.047 ms before the callback and 8 us after it.
  These are host-local operations, not cross-clock frame IDs.
- Async virgl callbacks expose a distinct backend head-of-line problem:
  ready fence 624 waited 29.230 ms before the used reply in `Y16B1` while the
  same owner drained later control commands. Async alone was not adopted:
  both paired completion tails worsened (19.025/19.198 → 23.854/30.938 ms
  and 49.369/54.946 → 61.896/63.832 ms). A completion-first experiment
  helped both pairs but retained a 276-ms maximum; this is not a stutter fix.
- With Linux fbdev off in the virtual DVM only, `fb0` disappeared and the
  measured slow `TRANSFER_TO_HOST_2D` records (>5 ms) fell from 8 and 20
  per control boot to zero; DVM KMS and serial remained live. Primary frame
  completion p99/max (ms) was 53.839/64.643 → 111.309/130.705 and
  131.000/185.647 → 49.734/118.601. One legacy handoff batch had missing
  IDs; these are independently valid primary timings, not handoff results.
  Removing that console work alone did not reliably fix the input tail.
- [Fuchsia Flatland](https://fuchsia.dev/fuchsia-src/concepts/ui/scenic/flatland/timeline)
  separates submission permission, acquire readiness, resource release and
  actual presentation. [QNX Screen composition](https://www.qnx.com/developers/docs/6.6.0_anm11_wf10/com.qnx.doc.screen/topic/manual/cscreen_composition.html)
  uses independent hardware planes when present, and [VirtIO GPU](https://docs.oasis-open.org/virtio/virtio/v1.3/virtio-v1.3.html)
  defines a cursor queue separate from slow control commands. In this tree,
  `process_cursor_queue` acknowledges cursor operations without presenting
  them. Do not claim a fast cursor plane or mark a scene fence complete
  to keep pointer movement responsive. RustOS currently bakes the pointer
  into the composited scene. A real independent cursor path needs a live
  provider capability and exact display-generation ownership, a move-only
  mailbox, verified backend support, and a legacy single-cursor fallback.
  This is an inference for RustOS, not evidence that those designs fix our
  host render fence. A cursor-plane fix would not hide application redraw
  latency, which still needs a bounded render/present scheduler.
- Bounded GPU control turns (`RUSTOS_CH_GPU_BOUNDED_CONTROL=1`) poll fences
  and publish ready replies before self-kicking the rest of the queue.
  At most 8 commands or 500 us of admission between polls; a non-preemptible
  virgl call itself may run longer. Never release a fence early. This is an
  opt-in Cloud Hypervisor source change, independent of uiserver's opt-in.
  In two crossed, same-binary 16-vCPU A/Bs (`K16*`), GUI completion p99/max
  (ms) was 127.837/157.391 → 42.641/45.308 and
  109.864/167.740 → 33.837/37.029. Handoff p99 was mixed
  (94.419 → 73.810 and 44.394 → 85.333 ms); no default promotion.
- Both K16 candidate p99/max frames in the first B boot (seq 113, 116)
  were found by the DVM's 20-ms safety rescan. Their DVM render receipts
  were just 1.363/1.414 ms, but RustOS submit-to-completion took
  23.151/23.245 ms. Identify host eventfd send, MSI injection and guest UIO
  delivery for these exact sequences before claiming an interrupt loss
  location; a rescan proves the wait path, not where the signal became late.
- The frozen acceptance exporter now handles `EAGAIN` with a batch deadline
  and never emits a successful END after an unadmitted frame/handoff record.
  All four K16 launches had exact 128 primary, 128 receipt, and 128 handoff
  rows; the production logging path is unchanged. Uiserver tests: 430 passed.
- Private raw cohorts: `build/r3p/evidence/{F16*,Y16*,U16*}`. Host GL command
  wall versus thread-CPU timings do not distinguish runqueue latency from
  blocking inside the host driver; tracefs access was denied to the user.

## Ring 3 follow-up: exact launch retirement, detached warm reads and UI wait

- The read-only FAT warm-discovery lane is separately bounded from demand
  faults. It carries the original end and an exact mounted source lease;
  unsupported providers may use the old route, lease/mount races and
  deadlines may not. Immutable snapshot map construction and map currency
  checks no longer wait for media while holding the VFS namespace. Mutable
  first-path setup stays in its old lane; a file-map generation alone does
  not fence rename, truncate or dirty overlays.
- Watched app cancellation now retains the exact PID+generation observation
  and outstanding session charge until a terminal TAKE. A successful kill
  request is not exit evidence; it stops retries, not accounting. Refused
  kills keep bounded retirement custody and unresolved launches remain
  Unknown, not a second start. Runtime launch activation is still serial;
  live/running publication and charge semantics must be separated from
  speculative preparation before widening it.
- The GPU experiment reuses the existing GPU waiter for software hints. It
  does not consume completions or change display FD semantics. The existing
  listener remains the default. The opt-in comparison must show both
  producer rails exercised and validated frame completions; compare p99 and
  maximum before deciding whether to promote.
- L0 publishes a versioned read-only observation in the RustOS-only input
  aperture; it is observable through the live netd broker without consuming
  input, and closes even if the input ring has no credit. This is not a
  network fence. In particular a previously posted TX can still be owned
  by the Linux relay; its writable tail is not L0 authority. The legacy
  inputd transition ACK remains mandatory. Do not enable independent input
  across a DVM handover until the old egress owner and outstanding queue
  are demonstrably stopped or drained and no old netd staged packet can
  republish under the next host lease. Current CH/passt has no independent
  network-fence receipt: input-control reconnect keeps the live VMM, and
  even the DVM-restart fixture reuses the network aperture. The DVM TX
  consumer cursor reports AF_PACKET acceptance, not host output drain.
  Prefer an L0-owned network-only quiesce/rebind, with an exact retired
  backend-incarnation receipt and fresh queues. Do not reset storage or
  display or reopen the old virtio queue under a new passt process.
- Private integration: 16 vCPU DVM abrupt restart passed, with checksum
  receipts for CPU 0–15 and netd's observed `open(1) → closed(1) → open(2)`.
  This exercises the L0 observation, not an egress fence or independence
  from the legacy ACK. Static source conformance and targeted host proofs
  passed; no full PR seal is implied.
- The eventfd/combined-wait A/B used 8 vCPU and exact 128-sample cohorts.
  Valid legacy consume-to-completion p99/max (ms): A1 81.017/90.300,
  A2 16.844/17.208, A3 117.822/125.186. Valid candidate: B1 21.713/95.542,
  B3 39.875/46.023. B2 was rejected (handoff IDs 14 and 15 absent);
  do not pool its completion subset. B1's ready-to-dequeue p99/max got
  worse relative to A1 (72.398/76.548 → 84.263/108.927 ms). That private
  syscall is retired; do not promote it.
- The lower-overhead replacement reused the IRQ waiter for an authorized
  software hint and removed the eventfd/general waitset. C1/D1 (100 exact
  samples) reduced input-producer wake-call p50/p99/max from
  10.480/283.531/897.449 to 6.542/110.707/113.973 us. D2 also reported 100
  rows (6.041/62.046/92.493 us); C2's separate wake-call series was
  incomplete and is not a second paired producer result.
- Four strict 128-frame collections passed. Legacy-to-candidate
  consume-to-completion p99/max moved 90.203/125.463 → 339.718/344.521 ms
  in the first pair and 38.842/51.118 → 60.657/62.528 ms with the order
  reversed. Kernels and netd hashes matched; the signed UI payload
  differed by the opt-in flag. The slowest D1 sample retained exact receipt
  (generation 1, epoch/sequence 29): 344.521 ms total, 238.986 ms after
  submit, including 235.889 ms reported by the DVM render stage. That is
  not raw GPU execution time or evidence that the wake call caused it.
  The candidate is still opt-in; prove the tail and revoke/restart before
  considering promotion. Static source, scoped kernel tests and
  12 source-backed UI Loom/Shuttle tests passed.
- Private build, source checks and benchmark evidence: `build/r3p/evidence/`.
  No default image change, stage promotion, commit or push.

## Ring 3 role consolidation (2026-12-19)

- The old sessiond launcher is not the authority behind endpoint 11. The work
  removes that duplicate process only after checking the signed staging
  catalog relationship; runtimed remains the single automatic-launch owner.
- Keep separate policy owners and capabilities. Rootd and initd share loader
  wire construction, not supervision or placement. Initd now sends spawn to
  the endpoint it actually observed, instead of discarding the live lookup
  and consulting the one cached for activation. Common path canonicalization
  does not rewrite argv[0] or renew the absolute deadline.
- Runtimed resolves immediately admitted launch metadata once. Queued launches
  reauthorize against the current catalog and their original deadline. Unknown
  automatic/KVM launches no longer resubmit. The private qualification marker
  is not read for unrelated desktop IDs.
- VFS validates the detached mount/provider/source before and after bulk I/O;
  tracked FAT map admission stays under the device, not the namespace lock.
  Snapshot source construction drops the namespace guard before taking the
  FAT device lock. Positive early-image file admission carries the length
  across chunks. Storaged reuses pre-flush geometry but keeps the post-flush
  generation check. Initial path-based warm discovery and the required late
  snapshot/cache validation still exist.
- Inputd retains the exact next session step and unobserved suffix, with no
  queue lock across network acknowledgment. Missing netd waits on its live
  endpoint publication within the original lease. The receipt remains
  mandatory. Native console commits from the runtime's exact policy role no
  longer query devmgrd for their four fixed operation numbers; foreign
  processes and dynamic device routes keep their checks. UI wait ownership is
  independent of input dispatch. Winsrvd does not schedule a repeated poll
  for a timer message that is already published.
- Outstanding design gates: do not parallelize runtimed launches while exact
  PID-generation cleanup and refund are unresolved; do not drop the inputd
  to netd ACK until L0 and the packet broker can fence the previous transport
  incarnation independently; do not remove the GPU wake relay until the UI
  owner's wait can observe both FD readiness and native producer wakeups.
  These are authority or liveness boundaries, not optional round trips.
- Verified: private signed build and absence of the standalone launcher in
  its staged image. KVM 1/16 vCPU on one 4 GiB RustOS + 1 GiB DVM configuration,
  both exit 0; verified all actual CPU IDs, display, DVM synthetic keyboard
  and pointer ingress, gateway network round-trip, storage, six-second hold,
  and launched waitprobe 21/21 each. Targeted host tests, 10 UI Loom/Shuttle
  witnesses, herd7 ordering check with negative control, source conformance,
  timeout and formal registry checks passed. No new full PR seal, comparative
  performance run, physical-input verification, commit, push or default image
  change. Raw receipts: `build/ring3-roles-2026-12-19/`; the log-specific KVM
  subdirectories are recorded there. Only the two closed private test disks
  were removed; signed inputs and logs were retained.

## INET creation and FAT rename second pass (2026-12-18)

- Moved netd create wakeups after the socket-directory writer and deduplicated the Shard 0 worker notification. Kept post-shard transport/retirement order. Rootd exact charge uses one lookup and defers duplicate watch publication only in its bounded main poll. Authorization, custody, and synchronous replies are unchanged. Compact rootd wire remains opt-in.
- FAT packs an equal-slot name rewrite and trusts only a complete ASCII index for destination/alias absence. Mixed or ambiguous names use bounded authoritative first-match resolution. Fixed a multibyte-leading filename panic. Global dirty drain and existing FAT flush remain.
- Identical ELF, three accepted boots per arm: UDP create p99 20.08→10.01 ms, p50 153.2→163.0 µs; TCP socket p50 110.0→107.6 µs (no convincing improvement), listen lifecycle p50 rose in this cohort. FAT rename with 256 neighboring LFNs p50 298.5→26.1 µs, small rename 25.2→21.6. Trace separates directory/shard wait (~0.2 µs each), post-lock signals (~14–18 µs), Job RPC (~29–39 µs). Remaining socket work is those IPC/wake stages, not a demonstrated contended writer.
- Report and raw paths: `build/gap-rem/summary.md`; final profile-off signed image `build/gap-rem-img`. Latest signed pressure pair accepted. 1-vCPU candidate DVM exchange passed twice, one download timed out, UDP bursts vary; no bandwidth regression or improvement attribution. Stage unchanged, no commit/push/full PR seal.

## Six performance-gap paths (2026-12-18)

- Isolated patch changes UDP/TCP backing materialization and batches terminal provider receipt ACKs; Job charge, admission, and prepared FD publication remain authoritative. TCP/UDP SO_RCVBUF uses a separate size-sealed exact-epoch read-only projection. Netd phase measurements are opt-in with `RUSTOS_NETD_SOCKET_PHASE_PROFILE=1`.
- mincore walks page-table ranges; tmpfs uses stable per-entry cookies with a sleepable per-description cursor across copy-out. FAT reuses same-parent authorization and equal-span regular-file name slots, while retaining the global dirty drain because live path aliases do not prove physical write ownership.
- Evidence and reproducible methodology: `tools/bench/perf-gap.md`, `build/gap-opt/`. Separate signed candidate under `build/gap-opt-img/`; existing staged changes, default images, and live guest remain untouched. Full PR qualification is separate from focused host/KVM checks.

- Matched full-envelope, 8 vCPU, three boots per cohort: UDP/TCP socket 165.1/135.0 → 154.1/109.6 µs; TCP SO_RCVBUF 20.478 → 0.451 µs, mincore 16 MiB 21.05 → 2.254 µs, tmpfs 256 at 1 KiB 210.673 → 7.365 µs, FAT32 rename 37.55 → 24.375 µs. Compact accounting is opt-in: UDP p50 improved to 128.1 µs but p99 grew from 13.4 to 30.0 ms. Dedicated trace confirmed Job RPC and shard install as the principal sampled phases. Final default signed KVM boot and byte-level network smoke evidence recorded in the report.

## Netd timeout-zero epoll readiness (2026-12-18)

- Local patch: exact-epoch shared netd levels for zero-timeout level-triggered INET interests, with slot and shard validation around live ring cursors. Retain IPC for unknown/busy/unsupported levels, blocking/ET/one-shot and listener/netlink. Reset consumption invalidates POLLERR. The live VM and normal boot images were left alone.
- Separate signed image, 8-vCPU KVM, two accepted boots before/after and two Linux-KVM controls: single-socket p50 7.905–12.132 -> 0.662–1.533 us; 32 idle UDP watches 36.368–37.821 -> 4.539–8.315 us (Linux 0.280 us). Largest residual gap is the full interest scan. Unit, Loom/Shuttle and 1-vCPU loopback/DVM TCP smoke passed. Evidence: `build/netd-epoll-2026-12-18/summary.md`. No Chrome remeasurement, full formal PR seal, commit or push.

- 50% host CPU pressure: the control probe had one unexpected empty UDP result and five sampled 1 ms netd expiries; the candidate probe passed with no logged netd expiry. One boot per variant, not an all-workload liveness guarantee.

## Radeon 780M GPU matrix / fenced readback (2026-12-18)

- Added identical Linux-host/radeonsi and RustOS/virgl GLES2 tests for clear, CPU upload, texture copy and read at 64²/512²/1024², with 100 latency samples, pixel checks and strict per-cohort reporting. Repro: [GPU matrix](performance/gpu-matrix.md); raw evidence: `build/gpu-matrix/`.
- Post-fence EXECBUFFER readback queues at most four COPY-only chunks. Additional requests never wait for transport capacity; pending requests settle in order even on error. Rejected persistent bounce-cache variant (inconsistent benefit). No new protocol operation, zero-copy claim, or change to the prior atlas path.
- Same 780M, 8-vCPU KVM, three native Linux runs and six boots per RustOS build: 4 MiB read p50 1.622 -> 1.413 ms and p99 3.658 -> 2.293 ms; native 0.331/0.535 ms. Final 4 MiB upload 1.149 ms vs Linux 0.156 ms (p50); GPU texture copy 0.219 vs 0.120 ms. The other cases are not uniform wins: some tails increased. 25 compat, 15 transport and 5 xtask tests passed, and twelve comparable KVM runs completed. No commit or push.

## Atlas transport and staged texture upload (2026-12-18)

- Confirm the exact non-PMM virtio-pmem range before exposing coherent WB atlas mappings. The initial full snapshot is built in the selected shared slot, and subsequent exact-predecessor frames can patch a retired canonical slot directly. Rotation rebases a private snapshot using bounded damage history; rejection invalidates any edited slot identity. No frame writes into an in-flight slot.
- DVM staged GLES keeps a monotonic initialized row prefix bounded by validated source-0 UVs plus a sampling halo. Skip damage outside that prefix and initialize newly sampled rows from the immutable slot even if the new batch has only metadata damage. The initial wire snapshot, backend classification and output fence protocol are unchanged.
- Host Radeon 780M, OpenGL timer query, 3008x4160 RGBA8, 20 warmups/100 copies and destination pixel check: device-local copy p50 0.655 ms, p95 0.720 ms, p99 0.731 ms. This does not include submission, guest upload, composition or scanout.
- Matched 8-vCPU / 6 GiB RustOS + 1 GiB DVM KVM `core_gui` boots, 128 input samples per boot: prior separate CPU full copy 44.583–57.847 ms (median 49.104); final three had `copy_us=0 direct_atlas=1`. First RustOS submit moved from median 57.360 ms (53.933–71.223) to 23.334 ms (13.065–83.481); first shared-slot initialization dominated one remaining tail. First staged upload fell from 47.74 MiB by old source contract to 24.54–32.15 MiB measured, with 13–30 ms-order staged CPU upload-call latency (the three final samples 20.865 / 15.433 / 29.057 ms). Final input-to-observed-DVM completion p99 ranged 17.845–95.922 ms; no stable input tail or physical scanout claim.
- `cargo test -p uiserver`: 421 passed, 1 ignored. RustOS build, DVM package verification, performance source checks and DVM upload self-test passed. Three final KVM runs completed all input samples. Verified a 2880x1800 nonblank multicolor virtual scanout, virgl render/readback self-test, and guest fresh-process / DVM abrupt-exit recovery. Final self-test negotiated `blob=0 host_visible=0`; the virtual DVM path still stages GPU textures. No GPU unbind, VFIO hardware requalification, full formal PR seal, commit, or push. Raw evidence and standalone host measurement source: `build/atlas-perf/`.

## uiserver composition and input latency (2026-12-18)

- Moved the stable glass-rail blur onto the existing wallpaper-preparation worker, reused it only for matching clipped geometry and blur radius, and preserved the uncached fallback and pixel rounding. Added guarded AVX2 non-temporal copies for large aligned write-combined atlas rows (SSE2 fallback). The initial full-atlas protocol requirement is unchanged.
- Radeon 780M, patched Cloud Hypervisor/KVM, 8 vCPU, 6 GiB RustOS / 1 GiB DVM, WayClick plus DVM relay and input. Three boots per build: first atlas submit median 82.360 -> 57.590 ms; its scene preparation 32.685 -> 11.082 ms. Isolated copy times overlap, so no independent copy speedup is claimed. Steady uiserver FPS remains ~66 with 15 ms pacing; render, WayClick and DVM relay gates passed, but the overall GUI proof timed out on its cursor-input gate both before and after.
- In separate core_gui regressions with 16 warmups and 128 input-to-DVM-completion samples per run, both controls and both candidates completed with zero sample failures. Per-run p50: 11.003 / 6.091 -> 10.798 / 9.441 ms; p99: 321.822 / 72.683 -> 103.523 / 23.084 ms. Variation is high and no frame-budget guarantee follows. In a slow control sample, submit-to-completion alone took 313.743 ms while uiserver consumed 0.046 ms CPU; split DVM publication, render fence and present completion before tuning pacing. No physical scanout or multi-window saturation qualification. Raw logs: `build/uiserver-perf.PteJAe/`.
- `cargo test -p uiserver`: 420 passed, 1 ignored. `cargo xtask build` and `git diff --check` passed. No commit or push.

## Heavy WebGL fill shader (2026-12-18)

- Kept the 1024², 48-term GLSL reference and added a finite sine-sum specialization in the Mesa probe and offline Chrome page (`?shader`). The phase uses a near-zero limit and falls back to the original accumulation near the `fract` discontinuity. This is workload-specific, not a driver rewrite of shaders.
- Two fully checked Radeon 780M Mesa virgl runs (8 vCPU, 6 GiB, same CH, 12 warmups / 48 timed draws per variant): draw + `glFinish` p50 1.027 / 1.045 ms reference versus 0.400 / 0.399 ms specialized; p95 1.444 / 1.177 versus 0.629 / 0.566 ms. Both variants' 1024² pixel buffers agreed within one 8-bit red code on seven phases; the remaining channels matched exactly. This is offscreen wall latency, not the historical 52 FPS Chrome presentation measurement.
- Chrome page JavaScript syntax was checked, but no end-to-end Chrome run or FPS improvement is claimed. No kernel, DVM fence protocol, or GPU driver change in the shader batch.

## WebGL / virgl readback (2026-12-18)

- Packed base-level 2D RGBA/BGRA readback into otherwise untouched staging now downloads the exact span after its fence, without first uploading it. Unknown, padded, and mixed-use backing retains the upload/delta path.
- Same GA403UM Radeon 780M, 8 vCPU, 6 GiB, patched Cloud Hypervisor and Mesa virgl (1024² RGBA, 12 warmups, 64 timed reads per run): baseline p50 20.176 / 19.032 ms, p95 26.654 / 26.433 ms; candidate p50 1.825 / 1.778 ms, p95 3.103 / 3.043 ms. Both candidate runs passed byte checks and the full Mesa virgl KVM smoke. The standalone Mesa profile now stages pinned GLVND EGL without requiring Chrome.
- The Chrome WebGL workload is available in the offline test page, but the unmodified control Chrome hit an instruction-fetch page fault (pager-user-fault-vma-rejected, then SIGSEGV) before reaching the page. The previous Chrome 37 ms result is historical; the Mesa numbers are not a new Chrome or host result. No commit or push.

## Current Batch Status (2026-12-16)

- **Done & verified in this batch (uncommitted on workspace):**
  - Partition layout (`/partitions/C`, `/partitions/D`): moved 24 non-system Ring 3 app/probe packages from P0 to `C:`, keeping only `apps/mesavirgl` and `apps/smpqual` on P0; `kvm-smoke` defaults to writable `C:` disk; Chrome icon fix in `uiserver`.
  - Formal / contract hygiene & process-group signals: `formal/check-rust-source-contracts.py` `.toml.example` path regex fix; `kill(0, sig)` & `kill(-pgid, sig)` in `kernel/ps` + `kernel/compat` (`waitprobe` 21/21 pass @ 8v KVM; `winlat` 14/14 pass @ 8v KVM); `docs/ai/performance/wait-latency.md` updated.
  - TCP/UDP optimization & stability batch (`docs/ai/performance/network-turn-plan.md` §7):
    - **Phase 3 (DVM TX GSO):** BAR2 tail GSO pool (`15 x 64 KiB`), `NET_BROKER_OP_PACKET_TX_CAPS`, `TxStaging` TCPv4 coalescing, and `rustos-dvm-net` TX `PACKET_VNET_HDR` + fallback (Linux DVM `rebuild-net` + `verify-dvm` passed; live CH+`passt` NIC reports `ggso=0 gtso=0 gsg=0`; the relay no longer gates on `ggso`, so the DVM kernel segments the 64 KiB hand-offs in software (`tx_gso=1 segmentation=software`, `tx_gso frames=129` for the 8 MiB `dvm_tcp` upload; 1 vCPU upload median ~108 -> ~88 ms over 5 runs each, 4 vCPU `tcp=ok udp=ok`)).
    - **Phase 4 (`netd` bounded IPC & UDP TX):** per-call `ReceiveThread` authority, zero 32 KiB per-RPC heap allocs, 16 B `VirtualTable` compact rail (`NETD_COMPACT_OP_POLL_ONE` / `UDP_TX_SLOT`), `NET_REGISTER_*` spill receive with `ParkedNetWait` `RX_WAITER` custody, and synchronous compact UDP `sendto` fast path.
    - **Phase 5 (`netd` multicore stack sharding):** `ShardCluster` (`Shard 0` control/DVM/listeners/ARP/ND/Netlink + canonical 4-tuple data shards), per-shard `TcpTermination`/`StreamTx`/`UdpRx` + `SlotPool`, post-unlock cross-shard loopback & external TX drain, and multi-worker `netd-rpc-*`.
    - **Edges & 16-vCPU diagnostics:** `STREAM_RING_SLOTS` `16 -> 64`, unfused-ring `EPOLLET` `ring_progress` fix, post-attach `SO_RCVTIMEO`/`SO_SNDTIMEO` `retire_and_drain` + `blocking.rs` deadline, post-attach `MSG_WAITALL` FIFO assembly across `rx_ring` + `smoltcp`, `apps/netprobe/netprobe.c` `tcp_edges` suite, and `kernel/hal/src/arch/tlb_shootdown.rs` monotonic retry + `tlb-pv-flush-cap` + enriched timeout diagnostics.
    - Verified via `kvm-smoke --net-bench --dvm-net-bench` on **1 vCPU** (`tcp=ok udp=ok`, `dvm_tcp verified=1`), **4 vCPU** (`tcp_stream=332 MiB/s`, `tcp_stream_blocking=408 MiB/s`, `udp_burst=2000/2000`, `tcp=ok udp=ok`, `dvm_tcp verified=1`), and **16 vCPU** (`tcp_stream=383 MiB/s`, `tcp_stream_blocking=309 MiB/s`, `gaps_ge_900us=0`, `udp_burst=2000/2000`, `tcp=ok udp=ok`, `dvm_tcp verified=1`, zero `tlb-ack-liveness-timeout`).
- **Ring 0 VFS attribute/path caches + extra-disk clean cache (uncommitted, this session):**
  - `fstat`/`fstatfs`/`statx(fd)`/`SEEK_END` per-description cache and a 256-slot path-reply cache (`stat`/`statx`/`access`/`readlink`/path `statfs`), gated by vfsd grants (`VFS_OPEN_AUX_ATTR_CACHE`, `VFS_REPLY_FLAG_PATH_CACHEABLE` in the renamed `VfsIpcResponse::reply_flags`) and per-volume coherence generations (`service_ops/vfs_attr_coherence.rs`, `vfs_path_cache.rs`). vfsd's C:-only path fast paths now cover every mounted lettered drive. Disks behind the OS disk now use the Ring 0 clean file-page cache clean-only (`MountEntry::dirty_cache`). Contract: `docs/ai/abi/vfs-storage.md`; numbers: `docs/ai/performance/os-vs-linux-2026-12-16.md`.
  - `apps/ipcbench` `core_state` sparse-mapping SIGSEGV fix now rechecked on the exact signed-image ELF in three Linux KVM boots; all emitted the terminal child marker. Raw cohorts: `build/overnight-2026-12-19/linux/`.
  - Verified: `cargo xtask check`, focused `cargo test` (kernel-compat, kernel-ps, vfsd, rustos-user-abi, ipcbench, xtask core_paths), 1-vCPU `kvm-smoke` with net/DVM bench, core suites 1 vCPU (seek suite coherence check on C:), and `kvm-smoke --ipcbench-probe core_seek --disk <64M FAT32>` (coherence on C: and D:). `formal/verify-all.sh --profile pr` sealed (after fixing two stale `formal/implementation-mutations.tsv` anchors left by `06cc97d5`: `ipc-reply-bound-post-take-expiry-bypass` -> `2/2`, `sendmsg-oversize-rejects-instead-of-short-write` -> `5/5`), and 8-vCPU `kvm-smoke` with net/DVM bench passed. Not verified: a populated extra disk, cache hit counts on extra disks, the `core_state` Linux-guest rerun. `install_prepared_netd_socket_response_view` (occurrence 1/2) has no mutation witness.
- **Disk write gap (2026-12-16, after commit `6418c89b`):** an overlapped vfsd->storaged write pool measured slower (1 vCPU A/B, 2 runs each, very noisy host) and was reverted; see `docs/ai/performance/os-vs-linux-2026-12-16.md` "시도 2". Kept: storaged writes wait (<= 2 s) for a DVM ring slot instead of failing `EAGAIN` when read-ahead fills the ring and the write has nothing in flight. Next: stage timestamps for the ~0.45 ms per-64 KiB round trip.
- **agy batch completed by Claude (2026-12-16, uncommitted):** UDP datagram TX ring + loopback direct delivery (`NET_BROKER_OP_UDP_LOCAL_ROUTE`), vfsd/storaged 2 MiB shared write stage (`REGISTER_WRITE_STAGE`, `STAGED_FLAG`; `RUSTOS_VFS_INLINE_WRITES` A/B toggle), fork inherited-VMA batch publish, procd executor linger, per-CPU deferred reschedule IPI masks, wake preemption check against the target CPU. Claude added: batch-publish atomicity test, procd/storaged timing tags, ring-proof mirror rules for the UDP layout assert (`formal/ring-proofs.d/p3.tsv`), the stale `thread-creation-row-leaves-housekeeping-unkicked` anchor, ABI docs. Numbers: `docs/ai/performance/os-vs-linux-2026-12-16.md` "개선 3". Open: small-copy disk phase 200–224 ms (inconclusive vs host noise); `wake_to_run_futex` 8-vCPU p99 rose in one run; 1-vCPU loopback UDP bursts can drop a few percent (Linux-faithful). `procd` tests need `cargo test -p procd --features host-test`.
- **Unverified / gate status:**
  - PR profile sealed for the current working tree (2026-12-16, this session).

## Open / Disconnected Items

### Chrome / YouTube & App GPU

- **Live YouTube scanout corruption (`chrome-youtube` triage, unresolved):** live YouTube watch-page corruption (`dvm-gpu-screendump.sock` shows garbled tiles/polygon in guest scanout; no GPU/DVM errors logged) has not been replayed or bisected; prime suspect `virtgpu_render` `sync_shadow` concurrent shadow-BO pull/push.
- **Chrome 4K60 frame drops (`chrome-4k-perf`):** 8/16-vCPU offline 4K60 VP9 playback remains at `~34` DVM flips/s with `~217-219/480` drops (vs near-zero host drops); needs Chromium begin-frame -> decode -> swap ACK -> Wayland present timeline.
- **Chrome `--use-angle=swiftshader` crash:** GPU process exited early (`exit_code=4`) with a user fault + `Stale` VMA (`0xc408600000` in pid 194 tid 202); not root-caused yet.
- **App GPU hardware acceleration (`gpud` / native DRM, disconnected):** `gpud` service, multi-slot DVM ring + VMM config, kernel render-node/ioctl/`sync_file`/blob mapping, `uiserver` dmabuf v4 + explicit sync, `DeviceBuffer` write-fence, Wine Vulkan + ELF loading, `loaderd` GPU Job class, physical `S0b` hang-injection, generic `amdgpu_render.rs` proxy (blocked on real amdgpu hardware), and 4-vCPU `--gpu-pool-probe` `loaderd` `application-thread-budget` launch-order race remain open.

### Performance / Network / Wait / KakaoTalk

- **RustOS vs Linux full bench (2026-12-16, [os-vs-linux-2026-12-16.md](performance/os-vs-linux-2026-12-16.md)):** fd/path metadata syscalls were 9-16x slower and are now ~1.0-2.5x with the Ring 0 caches; `open`/`close`/`flock` remain 6-17x (one vfsd round trip, not cacheable). `exit_retire_to_reap` regressed ~2.3x vs the 2026-10-22 table (0.35M -> 0.80M cycles, cause not found). Fork/exit/exec 3-6x, pipe/socket latency 1.6-1.9x, FAT32 seq write+fsync 0.17x, UDP RR ~6-7x; `core_state` Linux guest crashes (`child-status=11`) and the xtask ratio table was refused by the 3% CPUID anchor gate, so ratios there are hand-computed from raw p50.

- **Network gaps (`docs/ai/performance/network-turn-plan.md`):**
  - **DVM TX GSO on hardware TSO:** GSO is live over `passt` with kernel software segmentation; hardware TSO over a physical/vhost-TSO-capable NIC (or an opt-in `tap` backend with `offload_tso=on`, which needs host `sudo`/`CAP_NET_ADMIN` and is not implemented) has not been measured.
  - **UDP RR latency & saturation:** loopback `udp_rr` p50 (`83-132 us` vs host `20-24 us`), physical NIC / external WAN saturation throughput, multi-flow scaling benchmarks, `MSG_WAITALL`/timeout changes after stream attach on extended stress, and suspected ET-epoll race on unfused rings under concurrent load remain to be profiled further.
- **Wait/latency structural bounds (`docs/ai/performance/wait-latency.md`):**
  - Linux `clock_gettime` ~0.48 us/call (no vDSO `AT_SYSINFO_EHDR`), Win32 64 KiB file I/O ~24 us (Ring 3 `vfsd` IPC boundary), 8v cross-CPU futex/event wake ~28-40 us, `kill(-1, sig)` `ENOSYS`, `setitimer`/`getitimer` absent, Win32 process-termination killed threads reporting tid 0.
- **KakaoTalk & Win32 UI open items:**
  - Startup disk I/O attribution after the early burst (~94k `storaged` reads) and online post-login / 2 s NT wait behavior; `x2.0` DPI text clarity on KakaoTalk main window; interactive resize/maximize with configure inset; `NtSetInformationToken`, `NtNotifyChange*`.
