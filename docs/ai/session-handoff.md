# Session Handoff

Dated resume head for genuinely open, disconnected, or unverified work.
Completed sessions and historical benchmarks prior to 2026-12-16 live in `git log`
(e.g. `git show HEAD:docs/ai/session-handoff.md`). Resume from
`git status --short`, `git log -1`, and [task router](task-router.md).

## Expanded Fuzzing Rounds 1–6 (Exit Leak, Panic, UI Resilience, Perf) — 2026-12-28 (unsealed, no commit)

- **Constraints preserved:** `FORK_EXECUTORS = 8` untouched; `sudo modprobe` not run (host sysfs observed: `vgif=1`, `vnmi=Y`, `halt_poll_ns=200000`, `lapic_timer_advance=Y`); no commit/push; `~/.local/share/rustos-disks/os.img` untouched (used `build/syzkaller/rustos-syz.img`); sanitizers/oracles (`hsz=`, `0xAA`/`0x5A`/`0xDD` quarantine, `fsck.fat -n`) strictly `#[cfg(debug_assertions)]` / `RUSTOS_PROFILE=fuzz`.
- **Bugs fixed across Batches 1–4:**
  - **100 MB/60s kernel heap leak (`8K` bucket, 96.6% = `4,304` B `executor::Fence::with_room()` leaked on every exit):** retired tasks called `yield_now()` while owning a `Fence` `Vec` and are never resumed. Added allocation-free `StackFence<N>` (`kernel/ps/src/multitask/scheduler/retirement_cleanup/executor.rs`) and `handoff_retired_task_to_housekeeping()` (`kernel/ps/src/multitask/current.rs`, `current/group_exit.rs`, `current/exec.rs`). Verified flat across 120s (`brokers-clean`: `8K = 361→361→364→360`, `heap_used = 28.6M→29.7M→29.5M→29.7M` vs `+12,735 (+100M)` prior).
  - **`weight.rs:53:5` scheduler panic (`ep0004-net-epoll-clean`):** `dispatcher.rs` `materialize()`/`claim()` switched to `runqueue::weight::observe(...)` for stale `sync_handoff` records outliving `release_retired`.
  - **`syscalld` spurious `ERROR_NOT_ENOUGH_MEMORY` (`nt-perffuzz` `op=reg`):** split `WIN32_COMPAT_QUEUE_LIMIT = 32` from `WIN32_COMPAT_EXECUTORS = 4` workers (`services/syscalld/src/win32_lane.rs`).
  - **DVM `ttyS0` `printk` mid-line interleaving:** switched `rustos-dvm-display.c` (`host confirmed peer readiness`) and `rustos-dvm-gpu-rpc.c` (`ready render=... capsets=...`, `pool`, `peer ready`) to write via `/dev/kmsg` with `STDERR_FILENO` fallback; rebuilt both `out` and `out-sim` `rebuild-display` (`51 signed module(s)`, schema-9, `cargo xtask verify-dvm` passed).
  - **`virtio_gpu` `validate_resource_create` parity with `virglrenderer-1.3.0` (`uapi.rs` + `rustos-dvm-gpu-rpc.c`):** added `Y_0_TOP` target restriction (`2D`/`RECT`), `PIPE_BUFFER` allowed bind list, texture disallowed `0`/`CUSTOM`/`STAGING`/buffer-only flags + required texture bind bit, and `PIPE_TEXTURE_3D <= 2048` (`0x1203`/`0x1201` did not recur in Round 4 `virtgpu-exec`, `cover=6827`).
  - **`vfsd` `submit_storage_mutation_once` (`services/vfsd/src/block/transfer.rs`):** stopped invalidating `STORAGED_ENDPOINT` on transient IPC admission refusal (`ENOSPC=28`/`EAGAIN`, reproduced in Round 3 `ep0005-fat-rw-clean` after `ipc-call-admission-refused`); regression test added in `services/vfsd/src/block/tests.rs` (note pre-existing `vfsd --bin vfsd --tests` drift below).
  - **`uiserver` `exit(134)` on transient `epoll_wait` `EBUSY` (`errno=16`):** added bounded retry (64×1ms) for `EBUSY`/`EAGAIN`/`ENOMEM` across all three readiness loops: `services/uiserver/src/input_loop.rs`, `services/uiserver/src/wayland_accept.rs`, and `services/uiserver/src/wayland.rs` (`transient_wayland_readiness_io_error`). Verified in Round 6 (`exp-r6-fault`): all 3 `waitset.register=rate:16` lanes logged `os error 16`, survived with zero `uiserver` exits, and passed `3/3 rc=0 crit=0`.
  - **Campaign harness (`tools/agent/syzkaller-campaign.py`):** added `1..=180s` timeout check, `kvm_start_ns` mtime guard against stale log copying, and relaxed default fault rates (`rate:16~20`) so fault epochs sustain execution instead of aborting `syz-executor` in ~4s. Also added `cargo xtask sync-c-drive` (`tools/xtask/src/cli.rs`) and `nt-perffuzz` per-op error logs/`v0..v3`/direct `Reg*` code (`apps/windows/nt-perffuzz/main.c`).
- **Performance & structural optimizations (permanent):**
  - `kernel/mm/src/memory/heap.rs`: `first_not_byte()` `u64` quad-chunk scan for `0xDD` quarantine (`24.4M -> 847k` samples in Round 4, -96.5%), plus permanent `#[cfg(debug_assertions)]` 16-bucket `hsz=` telemetry in `debug-oracle:`.
  - `kernel/compat/src/user/syscall/linux/service_ops/{vfs_meta/net_wire.rs,vfs_meta.rs,local_unix.rs}`: `IovecList` (inline 16) + `with_iovec_send_slice` (stack `<= 4096`) eliminating 3 per-call heap `Vec` allocs on Unix `sendmsg`/`recvmsg` (`wayfuzz` `wl_commit` `20–22µs -> 15–16µs`, -25–27%).
  - `kernel/compat/src/user/sysops/virtgpu_render/ops.rs`: `get_caps` switched to `rpc_submit` + `rpc_finish_consume` (zero `Vec` bounce copy; removed unused `Vec`/`ENOMEM` imports and temporary `vg-rc:` print).
  - `kernel/ps/src/multitask/process_table/{jobs.rs,spawn.rs}`: single-pass `subtree_stats` for `job_info` (3→1 walks) and `admits()` (up to 3→1 walks/level), removed dead `subtree_threads`, and folded `slot_is_live` + `admits_process` directly into `reserve_spawn_in`'s existing `PROCESS_TABLE.lock()` (3→1 lock acquisitions, closes TOCTOU).
  - `libs/rustos-svc-runtime/src/kcov.rs`: 16 per-CPU `rdtscp`-indexed cache-line-aligned KCOV PC/CMP shards.
  - `kernel/io-manager/src/io/dvm_gpu_rpc.rs`: `pending_used: u64`, `WAITERS_MASK`, lock-free `COMPLETION_CONSUMER`/`DRAIN_SEQ` poll gating.
  - `kernel/ps/src/multitask/{scheduler/retirement_cleanup/busy.rs,task_table.rs,scheduler/scheduling_runtime.rs}`: `StateLeaf::lock_read()` / `ReadGuard` and lock-free `context_cpu_mask: AtomicU64`.
- **Verified fuzz rounds & checks:**
  - `exp-r3-all` (12×120s, clean+fault): **12/12 `rc=0, crit=0`** (`brokers-clean` `exec=13213 cov=2157`, `linux-ext-clean` `exec=5328 cov=7522`, `virtgpu-exec-clean` `exec=3115 cov=6225`, `amdgpu-pool-clean` `exec=8264 cov=5677`, `net-epoll-clean` `exec=9053 cov=6864`, `fat-rw-clean` `exec=5712 cov=7632`, `fat-rw-fault` `exec=2217 cov=8594`).
  - `exp-r4-all` (12×90s, seeded): 6/6 clean `rc=0, crit=0` (`linux-ext cov=8251`, `virtgpu-exec cov=6827`, `amdgpu-pool cov=6729`, `net-epoll cov=7482`, `fat-rw cov=8292`, `fat-rw-fault rc=0 crit=0`); fault `ep0007/0008/0010` exposed `uiserver` `EBUSY` panic -> fixed in Batches 4–5. `exp-r4-apps`: `wayfuzz RC=0` (`wl_commit` `15–16µs`, `8K=21`), `nt-perffuzz RC=0` (all 17 ops `err=0`, 5–25% faster, `8K=22`).
  - `exp-r5-fault` (5×90s): `virtgpu-exec`/`net-epoll`/`brokers`/`amdgpu-pool` `rc=0, crit=0`; caught `wayland.rs` `EBUSY` site -> fixed. `exp-r6-fault` (3×60s, `waitset.register=rate:16`): **3/3 `rc=0, crit=0`**, all 3 logged transient `os error 16` and recovered.
  - Unit tests: `kernel-ps` (`retirement_cleanup`/`current::exec`, `process_table::jobs` 45/45), `kernel-mm` (`memory::heap` 27/27), `kernel-compat` (`virtgpu_render`/`local_unix`/`net_wire` 40/40), `uiserver --bin uiserver` (163/163), `test_syzkaller_campaign.py` (7/7), `syscalld win32_lane` (7/7), `rustos-svc-runtime` (87/87), `kernel-io-manager dvm_gpu_rpc`.
  - Default non-fuzz `cargo xtask build`: `RC=0` (`total=3.283s`); `cargo xtask check`: `RC=0` (`2m47s`); 4/4 offline 8-vCPU smokes (`KVM_RUSTOS_MEMORY_MIB=4096`, `--no-build`): `dmabuf` `RC=0` (`387ms`), `fps` (`--min-ui-fps 50`) `RC=0` (`513ms`), `gpupool` (`out-sim`, `256 MiB`) `RC=0` (`186ms`), `mesa-virgl` `RC=0` (`571ms`); `git diff --check` passed.
- **Remaining / open / unverified:**
  - Pre-existing `vfsd --bin vfsd --tests` compile drift (15 errors: `block.rs` missing `#[cfg(test)]` imports of `submit_storage_mutation_once`/`bulk_read_eagain_backoff_ms`/`BULK_READ_EAGAIN_MAX_RETRIES`, `operation_end.rs:67` `Vec`, `block/tests.rs:138` private `ReadStage.base`); `vfsd` binary itself builds cleanly.
  - Pre-existing `fsck.fat -n` 2 warnings on `rustos-syz.img` (`part1` boot-sector label `'RUSTOS'` missing in root dir; `part2` boot sector vs backup diff); zero cluster corruptions.
  - Round 4 remaining hot PCs (mostly fuzz-mode/contention baseline): `HeapCore::release_block` (`3.1M`), `SlotState50::spin_lean` (`1.1M`), `append_ring3_pc_batch` (`1.1M`), `dispatch_priority::Publication::begin` (`1.0M`), `ProcessTable5::spin_lean` (`644k`), `current_identity::read_state` (`636k+481k`), `Resources53::spin_lean` (`509k`), `tlb_shootdown::acquire_space` (`501k`).
  - `formal/verify-all.sh --profile pr` unsealed; DVM `CONFIG_KCOV` disabled; syzkaller `type: "none"` disables built-in `reproLoop`; `PollScan`/`WaitObservations` inline buffers not added; real-app benchmarks (`Chrome`/`tetr.io`/`ipcbench`), physical GPU passthrough, and commit/push remain open.

## A + B Full-Debug Sanitizers, Bug Fixes, and Fuzz Expansion — 2026-12-28 (unsealed, no commit)

- **Constraints preserved:** `FORK_EXECUTORS = 8` untouched; `sudo modprobe` not run; no commit/push; `~/.local/share/rustos-disks/os.img` untouched.
- **Stream A fixes:**
  - `storaged bulk write errno=22`: fixed `kernel/compat/src/user/syscall/linux/ipc_ops/fast_call.rs:313-360` so `FastRollback::ReceiverOwnsRequest` retries `arm_block_current_task_on_reply` via `reply_wait::retry_refused_reply_arm` instead of cancelling live IPC with spurious `EINVAL`.
  - `virtio_gpu` `0x1203 (0x106)` + `0x1201 (0x204)` root-caused (`0x204` = `RESOURCE_CREATE_3D` fenced, CH maps any `virgl_renderer_resource_create` error to `0x1201` without inserting `res_id`, unfenced `0x106` `ATTACH_BACKING` replies `0x1203` first on `close(fd)` flush): mirrored `uapi.rs` `VIRGL_BIND_BUFFER_ONLY`, packed 24-bit RGB, and `bo_handle == 0` checks in `driver-domains/linux/package/rustos-dvm-display/src/rustos-dvm-gpu-rpc.c`.
  - DVM serial `ready` line interleaving: replaced musl 80-byte-split `fprintf(stderr, ...)` in `rustos-dvm-gpu-rpc.c:3473` with single `snprintf` + `write(STDERR_FILENO, ...)`, rebuilt via `make -C driver-domains/linux rebuild-display && cargo xtask verify-dvm` (50 signed modules, schema-9 verified). Note: `Starting crond: ` can still precede it on the same line, which `split_once("rustos-dvm-gpu-rpc: ready ")` accepts.
  - Post-boot fault-injection arming: moved `fault_injection::init_from_qemu_fw_cfg()` in `kernel/executive/src/boot.rs` after boot self-tests and before `rootd` spawn so `alloc.frame=rate:2` no longer panics `immutable smoke` (verified `immutable-private-mapping-smoke` passes).
  - `formal/ring-proof-kernel`: fixed `charge.rs:21` `E0433` (`nucleus_core::util::lockdep` rules in `formal/ring-proofs.tsv` and `formal/ring-proofs.d/lf.tsv` plus `STOCK_CONFIG_GEN`/`LEAF_STOCK`/`STOCK_DRAIN` rules); `cargo check --manifest-path formal/ring-proof-kernel/Cargo.toml` passes.
  - `kcov_ops.rs` formal mapping: added `[[source_mappings]]` in `formal/contracts.toml` (`service-call-authority/ServiceCallAuthority`), regenerated `docs/ai/formal-contracts.generated.md`, and passed `cargo xtask formal-contracts test` (`selections=22 tests=498 associations=515`).
  - `futex` re-enabled in `round52–55` + `round58` by adding `syz_create_resource$futex` and `clock_gettime` (confirmed `0` disabled `futex` lines in `verify-final`).
  - `KVM_RUN_DIR` isolation added to `tools/xtask/src/kvm/{layout.rs,options.rs,cloud_hypervisor.rs}` and `--run-dir`/`--repro`/`--fsck-oracle` added to `tools/agent/syzkaller-campaign.py` (`test_syzkaller_campaign.py` 7/7).
  - Contention reductions: `CachePadded` on `Task::{identity_writer,retirement,context_budget,creation_work}` (`kernel/ps/src/multitask/task_table.rs` + 3 Deref sites) and `PENDING_PRIME_RELEASE_COUNT` lock-free empty fast-path in `kernel/io-manager/src/io/dvm_gpu_rpc.rs`.
- **Stream B expansion (oracles/sanitizers strictly `#[cfg(debug_assertions)]` / Tier 3 `fuzz` only):**
  - Full-debug heap sanitizer (`kernel/mm/src/memory/heap.rs`): `0xAA` uninit poison on fresh buddy spans, `0x5A` full-slack tail redzone check, `0xDD` poisoned per-`HeapCore` buddy quarantine (`64` slots, `<=64 KiB`, drained in `drain_all()`) with `full_debug_quarantine_catches_buddy_use_after_free` passing (`27/27`).
  - Full-debug leak-census oracle (`kernel/executive/src/boot.rs` `drain_debug_leak_oracle`): emits `debug-oracle:` every 30 s via `debug::write_debugcon_only_line` with `heap_live`, `heap_slots`, `heap_used`, `phys_free`, `tasks`, `procs`, and all 8 `kmem_charge` classes (verified live in `verify-final`).
  - Full-debug `fsck.fat -n` oracle in `tools/agent/syzkaller-campaign.py` (auto-enabled for `profile == "fuzz"` on `fat-rw`/`linux-ext`; verified on `part1` & `part2`: 0 cluster corruptions, 2 pre-existing boot-sector label/backup warnings).
  - Direct RustOS broker syzkaller descriptions: generated `build/syzkaller/sys/linux/dev_rustos_brokers.{txt,txt.const}` (85 `SYS_RUSTOS_*` calls), `round58-linux-extended.cfg`, `round59-brokers.cfg`, and rebuilt `bin/syz-manager` + `sys/gen/linux_amd64.gob.flate` + `executor/syscalls.h` via `make -C build/syzkaller descriptions manager`.
  - Expanded `apps/wayfuzz/wayfuzz.c` (11 -> 14 ops: `wl_seat`/`wl_data_device_manager`/`zxdg_decoration_manager_v1`, `xdg_toplevel` state machine, `wp_viewport.set_source`, `wl_region`, clipboard `set_selection`, `set_cursor`, `SCM_RIGHTS` memfd bursts in `bad_wire`) and `apps/windows/nt-perffuzz/main.c` (9 -> 17 ops: mutex/sem, timer, registry, atom, file lock/find, suspend/getcontext, window state, clipboard, bad ioctl/dup; `g_err_logs` cap `16 -> 32`).
  - Added deterministic host wire/DVM fuzz unit tests: `winsrvd wire::tests`, `inputd dvm_protocol::tests`, `loaderd request_strings::tests`, `netd commercial_protocol::tests`, `kernel-io-manager io::dvm_gpu_rpc::tests`.
- **Verified results:**
  - `verify-ab-1` (`virtgpu-exec`, 45s): clean `rc=0`, `exec=2514`, `corpus=93 (13193B)`, `coverage=5021`; `alloc.frame=rate:2` passed `immutable-private-mapping-smoke` then failed `runtimed: contract-unreadable errno=11` under constant 2/1000 frame failures.
  - `verify-ab-2` (2×45s): `linux-ext` `rc=0`, `exec=404`, `corpus=13`, `cov=2133`; `fat-rw` `rc=0`, `exec=2000`, `corpus=59`, `cov=4678`.
  - `verify-final` (`virtgpu-exec`, 45s): `rc=0`, `exec=983`, `corpus=35`, `cov=4280`, live `debug-oracle:` ×2 emitted, `0` disabled `futex` lines.
  - Default non-fuzz `cargo xtask build`: `RC=0` (`total=3.463s`); smokes `dmabuf` `RC=0`, `fps` `RC=0`, `gpupool` (`out-sim`) `RC=0`. (`mesa` flag `--virtgpu-render-probe mesa` was invalid CLI syntax, not a runtime failure; `dmabuf`/`fps` both executed `virtgpu render probe`.)
- **Still open / hardware- or scope-limited:**
  - `round59-brokers.cfg` needs `syz-executor` rebuilt against the updated `executor/syscalls.h` and staged into `build/syzkaller/rustos-syz.img` before guest execution of the 85 new `SYS_RUSTOS_*` calls.
  - `apps/wayfuzz/wayfuzz.c` and `apps/windows/nt-perffuzz/main.c` were expanded in source; guest binary staging/re-run on `rustos-syz.img` was not executed in this turn.
  - Full `CONFIG_KCOV` in `driver-domains/linux` (`board/linux.fragment`, currently disabled though `CONFIG_ARCH_HAS_KCOV=y`) and cross-domain async thread coverage attribution were not enabled in this turn.
  - Physical GPU (`amdgpu`/`i915`/`nvidia-open`), `syz-manager` built-in `reproLoop` (Go VM plugin), full LLVM-instrumented shadow-memory `KASAN`/`KMSAN`/`KCSAN`, per-thread Ring3 KCOV sharding, `out-sim` rebuild for `rustos-dvm-gpu-rpc.c`, raw L2/L3/L4 live packet fuzzing, `formal/verify-all.sh --profile pr` seal, and real-app benchmarks (`Chrome`/`tetr.io`/`ipcbench`) remain open.
  - Host KVM restore command: `sudo modprobe -r kvm_amd kvm && sudo modprobe kvm && sudo modprobe kvm_amd`.

## Syzkaller Strengthening (Ring3 KCOV/CMP + Persistent Fault-Injection Campaign) — 2026-12-28 (unsealed, no commit)

- **Correction verified in code:** `syscalld`, `vfsd`, `loaderd`, and `pagerd` already expanded `rustos_svc_runtime::entry!` (calling `kcov::init_tag`). The real Ring3 KCOV gaps fixed in this batch were:
  - `Queued` IPC receives in `kernel/compat/src/user/syscall/linux/ipc_ops/receive_ops.rs` never attached proxy KCOV (only `Fast` did), and stale proxies from detached receives were not cleared before waiting/receiving. Now both `Fast` and `Queued` attach after copy-out succeeds, and `detach_proxy_kcov_current_task()` runs on receive entry.
  - `ipc::try_recv_with_sender` (`libs/rustos-svc-runtime/src/ipc.rs`, used by `pagerd`) omitted `kcov::reset_local()`.
  - `pager_fault_wait` / `pager_fault_reply` (`kernel/compat/src/user/syscall/linux/pager_fault_ops.rs`, `libs/rustos-svc-runtime/src/pager.rs`) now attach/detach proxy KCOV and reset/flush Ring3 buffers on demand-paging faults.
  - Added Ring3 `KCOV_TRACE_CMP` end-to-end: `KCOV_ACTIVE_CMP_COUNT` + `append_ring3_cmp_batch` (`kernel/nucleus-core/src/kcov.rs`), `has_active_cmp` + `TRACE_CMP` dispatch & balanced enable/disable (`kernel/ps/src/user/kcov.rs`, `kernel/ps/src/api.rs`), bit-62 active-CMP hint on `SYS_RUSTOS_KCOV_SUBMIT` (`kernel/compat/src/user/syscall/linux/service_ops/kcov_ops.rs`), Ring3 `__sanitizer_cov_trace_{cmp*,const_cmp*,switch}` + gated CMP ring (`libs/rustos-svc-runtime/src/kcov.rs`), and `-C llvm-args=-sanitizer-coverage-trace-compares` for Ring3 services/static-PIE (`tools/xtask/src/build/mod.rs`).
- **Campaign runner & Cloud Hypervisor `fw_cfg` bug fix:**
  - Added `tools/agent/syzkaller-campaign.py` (+ `tools/agent/test_syzkaller_campaign.py`): persistent per-lane `workdir/corpus.db`, epoch snapshots, lane rotation, runtime `RUSTOS_FAULTS` validation & rotation, `coverage=`/`corpus=`/`exec total=` parsing, finding bundle capture (`guest.log`, `dvm.log`, `syz.log`, `manager.cfg`, `corpus.db`, `replay_cmd`), user-disk refusal guardrail. Note: `syz-manager` sets `VMLess=true` / `mgr.reproLoop = nil` when `type == "none"` (`build/syzkaller/pkg/mgrconfig/load.go:224-226`), and `kvm-smoke` locks `build/kvm/launch.lock`, so concurrent multi-VM `reproduce` still needs `KVM_RUN_DIR` + per-instance RPC port + a custom VM plugin.
  - Fixed `tools/xtask/src/kvm/guest.rs:792` (`append_fault_injection`): Cloud Hypervisor v55.0 defaults `FwCfgConfig` `kernel`/`cmdline`/`initramfs`/`acpi_table` to `true`, so UEFI (`--firmware`) boots rejected `--fw-cfg-config items=[...]` with `missing --kernel`. Explicitly passing `e820=off,kernel=off,cmdline=off,initramfs=off,acpi_table=off,items=[...]` makes runtime `RUSTOS_FAULTS` work on Cloud Hypervisor.
- **Verified checks & smoke runs:**
  - `python3 -m unittest -v tools/agent/test_syzkaller_campaign.py`: 6/6 passed.
  - `cargo test -p nucleus-core --lib kcov::tests`: 3/3 passed; `cargo test -p kernel-ps --lib user::kcov::tests`: passed; `cargo test -p rustos-svc-runtime --lib`: 87/87 passed; `cargo test -p xtask --bin xtask kvm::tests`: 97/97 passed.
  - `RUSTOS_PROFILE=fuzz cargo xtask build`: `RC=0` (`total=3.598s`); unstripped `nucleus`, `syscalld`, `vfsd`, `loaderd`, `pagerd`, `rootd`, `netd` each contain the 4 checked KCOV PC/CMP/switch symbols.
  - `smoke-v3` (`virtgpu-exec`, 2×45s, `fault-every=2`): `ep0000` clean `rc=0` `exec=1987` `corpus=76 (11297B)` `coverage=4876`; `ep0001` (`alloc.frame=rate:2;handle.reserve=rate:2;waitset.register=rate:2`) caught and bundled real boot self-test panic `immutable smoke: private write upgrade failed: OutOfFrames` (`kernel/mm/src/memory/address_space/immutable.rs:548:9`). Removed `alloc.frame` from default campaign rules (kept documented) until post-boot arming exists.
  - `smoke-v4` (`virtgpu-exec`, 2×45s, `fault-every=2`): `ep0000` clean caught and bundled intermittent DVM `[drm:virtio_gpu_dequeue_ctrl_func] *ERROR* response 0x1203 (command 0x106)` 1s into hold (`rc=1`); `ep0001` (`handle.reserve=rate:2;waitset.register=rate:2`) completed `rc=0`, `exec=637`, `corpus=25 (2533B)`, `coverage=3351` (`syz-executor` exited cleanly with `exit(67)` while OS stayed alive to tick 50).
- **Still open / unverified:**
  - `cargo xtask dev-plan` reports pre-existing `kernel/compat/src/user/syscall/linux/service_ops/kcov_ops.rs` lacks a formal contract mapping.
  - `alloc.frame=rate:P` panics boot-time `immutable smoke` (`immutable.rs:548`) because `fault_injection::init_from_qemu_fw_cfg()` runs at `kernel/executive/src/boot.rs:224` before boot self-tests.
  - `virtio_gpu` `response 0x1203 (command 0x106)` reproduced in `smoke-v4/ep0000` (finding bundle preserved under `build/syzkaller/campaigns/smoke-v4/findings/ep0000-virtgpu-exec-clean`).
  - Default non-fuzz `cargo xtask build` and offline smokes were not re-run after this batch.
  - Per-thread (vs single global) Ring3 KCOV ring buffer in `libs/rustos-svc-runtime/src/kcov.rs` remains unaddressed for multi-threaded services.

## Expanded Perffuzz Batches H–N (`round52`–`round57`) — 2026-12-28 (unsealed, no commit)

- **User constraints:** `FORK_EXECUTORS = 8` kept as requested; `sudo modprobe` not run; host still carries user-configured `lapic_timer_advance=N vgif=0 vnmi=N halt_poll_ns=200000`.
- **Expanded fuzz surfaces & bug fixes (all uncommitted):**
  - New/expanded harnesses: `rootd` Ring3 `kcov` (`services/rootd/src/{main.rs,main/ipc_server.rs}`), `apps/wayfuzz/`, `apps/windows/nt-perffuzz/` (with `ntfuzz-err` + `GetLastError()` capped at 16), `build/syzkaller/round5{2-virtgpu-exec,3-amdgpu-pool,4-net-epoll,5-fat-rw}.cfg` (always run with `KVM_RUSTOS_MEMORY_MIB=4096`; `round53` with `RUSTOS_DVM_OUT=out-sim RUSTOS_DVM_GPU_POOL_MODE=sim`).
  - Sleepable-lock leak on sibling kill (`DISPLAY_BACKEND` permanent `errno=19`): `lockdep::task_holds_sleepable_lock`, IRQ masking in `KernelWaitLock::try_acquire_at` (`kernel/io-manager/src/sync.rs`), guards in `group_exit.rs` and `exec_transaction/quiescence.rs`.
  - `uiserver` silent panic hook (`services/uiserver/src/diagnostics.rs` sync `debug_line` before abort) + `vendor/wayland-backend/src/rs/server_impl/common_poll.rs:338,376` (`.unwrap()` -> `let _ = ...` for destructor-removed `wl_callback`).
  - Win32 `VirtualAlloc`↔`MapViewOfFile` TOCTOU (`PendingWin32VaGuard`), `ntdll` `rustos_server_thread_exit()` after `LdrShutdownThread()`, `winsrvd` `MAX_CONNS = WAITSET_MAX_INTERESTS - 1` (`511`).
  - `formal/ring-proof-kernel` `build.rs` mirror/rule drift resolved across `b_waitset.tsv`, `dvm_cursor.tsv`, `phys_cache_custody.tsv`, `mm_stack.tsv`, and `ps.tsv` (`build.rs` now passes 100%; crate check stops at pre-existing `charge.rs:21` `E0433` unresolved `nucleus_core`).
- **Structural optimizations (Batches H–N):**
  - Batch H–K: `rustos-fault-injection` inline fast-path, word-batched phys frame alloc & `return_batch_to_central_locked`, `RES_VFS_CURSOR` blocking gate, `memfd` pre-zeroed frames, `tlb_shootdown` pre-check, `rtc` `count_hint`, `release_dead_jobs` skip, `render_node` deferred reap.
  - Batch L: switched all 9 interactive `criticality == 1` core services (`syscalld`, `vfsd`, `loaderd`, `initd`, `netd`, `devmgrd`, `inputd`, `storaged`, `runtimed`) in `services/rootd/src/service_manifest.rs` from `4_000_000` to `SCHEDULING_PERIOD_NS` (`10_000_000`, work-conserving); shrank `RTC_SLEEP_INITIAL_CAPACITY` `256 -> 16` (`kernel/hal/src/arch/rtc.rs`); `memfd` `allocate_with_zeroed_prefix` (`kernel/ps/src/user/memfd.rs`).
  - Batch M: `RetiredMap::set` caller-exclusive `Relaxed` skip guard (`kernel/ps/src/multitask/scheduler/reaper/retired_map.rs`); `TrackedSpinLock::try_lock` `is_locked()` pre-check (`kernel/nucleus-core/src/util/lockdep.rs`); batched `RemoteVfs` + `Socket` (`netd_refs::acquire_batch`) handle-ref acquire in `fork()` (`open_close.rs`, `netd_refs.rs`, `fork.rs`).
  - Batch N: raised `NETD_MAINT_SCHEDULING_POLICY` from `4_000_000` to `SCHEDULING_PERIOD_NS` (kept separate `NETD_MAINT_DOMAIN` & `criticality == 1`, kept `pagerd` 3ms + `uiserver` 6ms `criticality == 2` 90% `DEADLINE_UTILIZATION_LIMIT_PPM` cap intact) and removed the temporary `demote_budget_preserving_usage_with_criticality` helper; reverted `dvm_gpu_rpc.rs` `pause_iters` doubling (`16 -> 256`) after it regressed `round53f` from `57 -> 40/sec` (`wait_for_generation` 50k hits).
- **Verified fuzz/profile metrics (`RUSTOS_PROFILE=fuzz`, `KVM_RUSTOS_MEMORY_MIB=4096`, `procs=16`):**
  - `round54-net-epoll`: `19/sec` (2,485, `54d`) -> `40–42/sec` (5,216, `54e`) -> `37–39/sec` (4,920, `54f`) -> `37–38/sec` (4,880, `54g`); `domain=0x1/0x3/0x1001` refusal `43 -> 0`; `EndpointObject::spin_lean` `250,204 -> 27,194`.
  - `round52-virtgpu-exec`: `22–23/sec` (2,867, `52d`) -> `39–45/sec` (60 s, `52f`) -> `22/sec` (`52g`) -> `33/sec` (4,339, `52h`). Note `round52e` hit `[drm:virtio_gpu_dequeue_ctrl_func] *ERROR* response 0x1203 (command 0x106)` once (did not reproduce in `52f/52g/52h`).
  - `round53-amdgpu-pool` (`out-sim`): `62–64/sec` (`53d`) -> `56–57/sec` (`53e`) -> `40–44/sec` (`53f`, regressed by `pause_iters`) -> `56–57/sec` (7,288, `53g`, reverted); `rtc::disarm_sleep_waiter` `64,371 ->` absent from Top 8; `dvm_gpu_rpc::Inner::spin_lean` `32,266 -> 18,878` (`53f`) / `26,884` (`53g`).
  - `round55-fat-rw`: `41–43/sec` (`55d`) -> `34–36/sec` (`55e`) -> `32–33/sec` (`55f`) -> `11–12/sec` (`55g`, corpus drove `storaged reads=81,920` vs `1,024–2,048` in `55d–f`).
  - `round56j-wayfuzz`: `RC=0`, `uiserver panic=0`, `!EX=0`, `exit(11/15)=0`, `wl_commit` ~127k/worker (`16–17us`), virgl `err=0`.
  - `round57f-nt-perffuzz`: `RC=0`, all 9 ops `err=0`, 0 `ntfuzz-err`, 0 `winsrvd` crashes.
- **Unit tests verified:** `scheduling_context` 23/23, `user::memfd` 21/21, `arch::rtc` 16/16, `rootd --features host-test` 209/209, `lockdep` 27/27, `reaper` 11/11, `dvm_gpu_rpc` 21/21, `proc_broker_ops` 50/50, `vfs_socket` 41/41 (plus prior `uiserver` wayland 163/163, `phys` 115/115, `jobs` 45/45, `winsrvd` 70/70, `group_exit` 6/6, `sync` 3/3).
- **Final default (non-fuzz) build & 5/5 offline KVM smokes (`cargo xtask build`, `total=3.183s`; `KVM_RUSTOS_MEMORY_MIB=4096`, `--rustos-vcpus 8`, `--gui-dvm-surfaces --dvm-gpu-rpc`, `git diff --check` `RC=0`, `/tmp` temp logs removed):**
  - `chrome` (`/tmp/os-probe-copy.img`, removed): `RC=0` (`terminal_ms=3661`, `advisory_deadline_overshoot=1`, `kvm-1798447554787-117867-0.jsonl`).
  - `mesa`: `RC=0` (`terminal_ms=527`, `kvm-1798447567433-118026-0.jsonl`).
  - `dmabuf`: `RC=0` (`mode=virtio-gpu/virgl direct DMA-BUF zero-copy + native sync_file fence`).
  - `fps`: first run in `task-7427` hit `RC=1` due to Linux DVM serial-console `printk` splicing into `rustos-dvm-gpu-rpc: ready render=/dev/dri/render[    0.960709] input: ...` (`tools/xtask/src/kvm/gpu_render_selftest.rs:99-107`); standalone re-run (`task-7443`) passed `RC=0` (`terminal_ms=254`, `kvm-1798447619175-119179-0.jsonl`).
  - `gpupool` (`out-sim`): `RC=0` (`terminal_ms=207`, `P1..P8 passed over a 256 MiB window (4104 pool pages, 0 node fallbacks)`, `kvm-1798447600008-119030-0.jsonl`).
- **Remaining / open / unverified:**
  - `tools/xtask/src/kvm/gpu_render_selftest.rs:99-107`: serial `printk` interleaving broke `validate_gpu_rpc_worker_log` once (same class likely caused earlier 1st `chrome` `RC=1`).
  - `round52e` intermittent virtio-gpu DVM `[drm:virtio_gpu_dequeue_ctrl_func] *ERROR* response 0x1203 (command 0x106)` (did not reproduce in `52f–h`).
  - `round55g` `t=120s`: single `vfsd: storaged bulk write outcome unknown stage=ipc-call errno=22` (cause inside `SYS_RUSTOS_IPC_CALL` not yet pinned).
  - Remaining contention under heavy `net-epoll` fork/exit churn (`round54g`): `Cleanup50::spin_lean` (436k), `ContextBudget48` (136k), `DonationLedger45` (95k), `Identity51` (93k), `Placement55` (77k); plus `frame_custody_matches` linear CPU scan (60–70k across lanes) and `round53g` `SleepWaiterTable::spin_lean` (53k).
  - `formal/ring-proof-kernel` crate check fails at pre-existing `charge.rs:21` `E0433` (`nucleus_core`).
  - Uncovered fuzz areas: KCOV missing in `syscalld`/`vfsd`/`loaderd`/`pagerd`; no wire/malformed fuzzing for `winsrvd`/`inputd`/`devmgrd`/`initd`/`runtimed`/ELF·PE/`storaged` write-stage; no `timerfd`/`inotify`/`AF_UNIX` `SCM_RIGHTS`/`fcntl` locks/`mremap`/`madvise`/`execve`/signals/`tmpfs`/RustOS broker ABI direct lanes; no physical GPU, DVM ring-corruption, or raw L2/L3/L4 packet fuzzing; `wayfuzz` lacks `xdg-shell`/clipboard/DnD/focus-race; `nt-perffuzz` lacks remaining NT syscalls/Winsock/dir-notify.
  - Real-app benchmarks (Chrome/WebGL/`tetr.io`/`ipcbench`), `formal/verify-all.sh --profile pr`, commit/push not run. Host `kvm` defaults restore command: `sudo modprobe -r kvm_amd kvm && sudo modprobe kvm && sudo modprobe kvm_amd`.

## Kernel-Stack Pre-Commit Fix for `tlb-ack-liveness-timeout` (`round48`–`round51`) — 2026-12-28 (unsealed, no commit)

- **Root cause proven via KVM `ftrace` (`round50-trace-1`, 117 s; 780 MB trace deleted after extraction):**
  - Host A/B tests eliminated all suspected KVM knobs first:
    - `round48-vgif0-1..3` (`vgif=0 vnmi=N halt_poll_ns=0 lapic_timer_advance=Y`, `xAPIC` MMIO): 2×180 s PASS, #3 FAIL at 1 s (`POST-HLT cpu=0 isr7=0x2 irr7=0x5 ppr=0xe0 eoi=6142 b=0x2 a=0x0 stuck=0 tlb=768/768 tmr=3204/3204`).
    - `round49-lta0-1` (`lapic_timer_advance=N vgif=0 vnmi=N halt_poll_ns=200000`, `xAPIC` MMIO): FAIL at 122 s (`POST-HLT cpu=7 isr7=0x2 irr7=0x4 ppr=0xe0 eoi=138021 b=0x2 a=0x0 stuck=0 tlb=14371/14371 tmr=28177/28177`).
    - `round50-trace-1` (under KVM `ftrace`): FAIL at 117 s (`POST-HLT cpu=2 isr7=0x1 irr7=0x7 ppr=0xe0 eoi=177905 b=0x1 a=0x0 stuck=0 tlb=15585/15585 tmr=27204/27204`, completing all three stuck vectors `0xe0`/`0xe1`/`0xe2`).
  - Exact `round50-kvm-trace.txt` sequence on `vcpu2-25579` (KASLR slide `0xffff8150dae00000`):
    - `5550.565290`: `kvm_inj_virq: IRQ 0xe0`; `5550.565291`: `kvm_entry: vcpu 2, rip 0xffff8150db4d4bf2 intr_info 0x800000e0` = `ProcessAddressSpace::clone_user_space_cow_after_demote + 0x72`, right after `sub $0x1000` × 6 + unprobed `sub $0xab8, %rsp` (`27,320 B` frame; default non-fuzz `build/image/nucleus.elf` has the same unprobed `sub $0xa78, %rsp`).
    - For 29.4 ms (`5550.565291` → `5550.594684`), `vcpu2-25579` issued **zero** `fee000b0` (`EOI`) writes, ran `__sanitizer_cov_trace_pc` (`5550.565352`), returned to ring 3 (`0x82a70e7f4e` at `5550.594352`), executed `dvm_network::publish_tx_batch_into_state` (`5550.594561`), and hit `idle_wait_iteration` with `ISR7=0x1`, `IRR7=0x7`, `PPR=0xe0`.
  - Mechanism: per-task ring-0 kernel stacks in `PML4[259]` pre-committed only `32 KiB` of `256 KiB` (`IST0`/`IST1`/`IST2` were already static in `gdt.rs`). Ordinary interrupts (`0xe0`–`0xe2`) have no `IST` entry and push their 40-byte frame onto the task's `RSP`. Pushing onto an uncommitted demand-paged page raised guest `IST2` `#PF` **after** `ISR` was latched; `rustos_page_fault_entry` demand-committed the page and `iretq`'d back to `clone_user_space_cow_after_demote` without any `#VMEXIT` or EOI, dropping the vector and wedging `ISR`/`PPR` forever.
- **Permanent fix & dead-code cleanup:**
  - `kernel/mm/src/memory/kernel_stack.rs` + `kernel/mm/src/memory/phys.rs`: set `KERNEL_STACK_PRECOMMIT_BYTES = KERNEL_STACK_DEFAULT_USABLE_BYTES` (`256 KiB`), leaving the `256 KiB` unmapped hardware guard zone intact; allocated frames via `try_pop_zeroed_frames_batch` + `#[cfg(rustos_boot_image)] alloc_frames_batch_kernel`, zeroing only non-zero-pool frames outside allocator locks and skipping redundant `invlpg` on `0 -> PRESENT`; changed `handle_page_fault` to fail closed (`GuardOrInvalid`) for all `PML4[259]` faults; removed `EMERGENCY_FRAMES`, `demand_commit_fault`, and unused `VirtAddr`.
  - `kernel/mm/src/memory/kernel_stack/protocol.rs`, `kernel/hal/src/arch/user_access.rs`, `kernel/ps/src/multitask/scheduler.rs`: removed dead `EmergencyFrames`, `demand_commit_pte`, `count_commit`, and the redundant `target_low` fallback probe; updated comments.
  - `formal/ring-proof-kernel/src/lane_mmstk_{concurrency,kani}.rs` and `formal/ring-proofs.d/mm_stack.tsv`: removed obsolete `kstack-demand-commit` and `kstack-emergency-frames` proofs and unused constants; updated `kstack-pte-words` description.
- **Verified regression & unit tests:**
  - `round51-kstack-1..6` (`RUSTOS_PROFILE=fuzz`, default `x2APIC` `arg0=0x2`, `sim`, unrestricted `1459/8569`, 8 vCPU, `procs=16`, 6×180 s = **1,080 s**): **`ALL_6_PASS=1`** (`RC=0` × 6, `coverage=8747–9610`, `21–28/sec`, `syz_clone p50=648.30–703.83ms`, `vfat p50=7.25–20.55ms`, `ex0e=5–23`, `ipc-service-reply-timeout=10–11`, zero `tlb-ack-liveness-timeout`, `kernel_stack`/`zero_phys_page` absent from Top 12).
  - Unit tests: `kernel-mm --lib kernel_stack` (`3/3`, zero warnings), `kernel-mm --lib phys` (`115/115`, zero warnings).
  - `formal/ring-proof-kernel` build blocked by pre-existing unrelated mirror drift in `kernel/compat/src/user/syscall/linux/service_ops/poll_epoll/epoll_wait.rs` (`build.rs:67`, not touched).
- **Final default (non-fuzz) build & 5/5 offline KVM smokes (`cargo xtask build`, `total=3.602s`; `kvm-smoke --no-build`, `KVM_RUSTOS_MEMORY_MIB=4096`, `--rustos-vcpus 8`, `--gui-dvm-surfaces --dvm-gpu-rpc`):**
  - `--chrome-gpu-launch-probe` (`/tmp/os-probe-copy.img`, removed): first run printed `outcome=success` (`elapsed_ms=1390`) and `Chrome offline WebGL2: 8 fenced virgl frames, exact readback and PRIME scanout pixels; no DRM submission errors` but exited `RC=1` (log cleaned before tail captured; trace `kvm-1798438410388-31995-0.jsonl`). Standalone re-run passed `RC=0` (`terminal_ms=1751`, `held 15 s with no guest exit or failure`, `kvm-1798438511798-32788-0.jsonl`).
  - `--mesa-virgl-probe`: `RC=0`, `elapsed_ms=394`, virgl capsets `0x6` (`kvm-1798438424691-32197-0.jsonl`).
  - `--app-dmabuf-probe --app-dmabuf-virtio-gpu`: `RC=0`, `elapsed_ms=322`, `mode=virtio-gpu/virgl direct DMA-BUF zero-copy + native sync_file fence` (`kvm-1798438433739-32355-0.jsonl`).
  - `--min-ui-fps 50`: `RC=0`, `elapsed_ms=552` (`kvm-1798438446913-32507-0.jsonl`).
  - `--gpu-pool-mib 256 --gpu-pool-probe` (`out-sim`): `RC=0`, `elapsed_ms=216`, `P1..P8 passed over a 256 MiB window (4104 pool pages, 0 node fallbacks; close-while-mapped intact; forced revoke SIGSEGV)` (`kvm-1798438456935-32666-0.jsonl`).
- **Remaining / unverified:**
  - Host `kvm`/`kvm_amd` can be restored to defaults (`sudo modprobe -r kvm_amd kvm && sudo modprobe kvm && sudo modprobe kvm_amd`).
  - Pre-existing `epoll_wait.rs` mirror drift in `formal/ring-proof-kernel/build.rs`, `FORK_EXECUTORS = 8` (kept per user), `formal/verify-all.sh --profile pr` unsealed, live Chrome YouTube/WebGL not run, uncommitted working tree; first `chrome` smoke `RC=1` root cause was not preserved in the script's filtered log.

## Batches F–G, Noise Floor, & `tlb-ack-liveness-timeout` Isolation (`round45`–`round47g`) — 2026-12-28 (unsealed, no commit)

- **User constraint:** `FORK_EXECUTORS = 8` intentionally kept as is.
- **Implemented permanent changes (all temporary `TEMP_EOI_DIAG` / `TEMP_TLB_*` / `TEMP_TMR_*` probes removed; duplicate `#[repr(C, align(64))]` in `kernel/ps/src/multitask/irq.rs` removed; verified clean via `rg` and `git diff --check`):**
  - **Batch F (lock-free `retain_process`, `Group` cache-line split, 1-pass `frame_publication`, `read_task_dispatch` wiring):**
    - `kernel/ps/src/multitask/process_table/identity.rs` + `tests.rs`: renamed `ProcessRefPin::OwnThread -> Pinned`, added lock-free `retain_pinned_process` wired into `own_process_ref`, `retain_process`, and `retain_process_by_pid` (with locked fallback when hidden/exiting/exec), and updated `ProcessRef::state()` to follow `published_process_state(self.handle)` so `vfork` child `exec` bundle swaps stay visible.
    - `kernel/mm/src/memory/charge.rs`: split `struct Group` into hot-write 64 B line (`usage`, `retainers`, `high_events`, `max_events`) + read-mostly `#[repr(C, align(64))] struct GroupConfig` (`limit`, `high`, `min`, `parent`).
    - `kernel/ps/src/multitask/scheduler/frame_publication.rs`: rejected mismatched `owner.state`/`cpu`/`runnable` before CPU scans, scanned `cpu_local::task_execution_owner(slot)` once instead of 3 times, and switched `read_dispatch` to `read_task_dispatch`.
    - `kernel/ps/src/multitask/current_identity.rs` + `execution.rs` + 10 scheduler files (`dispatcher`, `dispatcher/maintenance`, `dispatch_claim`, `bootstrap`, `bootstrap/initial_tasks`, `kernel_creation`, `frame_observation`, `runqueue/admission`, `runtime_profile`, `execution_interval`): added `suspended: bool` to `TaskDispatch` (still 3 words) and switched pure `(task_id, dispatchable, retired, suspended)` callers to `read_task_dispatch`.
  - **Batch G (`would_admit` stock fast path, 8-entry `unmap`/`range_query` scans, `tmpfs` `InodeMap`, conditional `read_state`):**
    - `kernel/mm/src/memory/charge.rs`: `would_admit(index, pages)` returns `true` in 2 loads when current-generation `LEAF_STOCK` already covers `pages`.
    - `kernel/mm/src/memory/address_space/pager_fault_mapping/unmap.rs`: added `scan_pt_present_entries` + `scan_present_user_leaves_with_pt` to map each 2 MiB PT once and skip 8-entry (32 KiB) zero chunks.
    - `kernel/compat/src/user/syscall/linux/kernel_vfs/tmpfs.rs`: replaced `BTreeMap<u64, TmpInode>` with compact open-addressed power-of-two `InodeMap` (`Option<Box<TmpInode>>`, Fibonacci hash, Knuth Algorithm R backward-shift deletion) + unit test.
    - `kernel/mm/src/memory/address_space/range_query.rs`: widened `first_pt_word_offset` from 4-entry to 8-entry (64 B cache line) scan with branchless `&`.
    - `kernel/ps/src/multitask/current_identity.rs`: `read_state` skips loading the 6 `pager_*` words when `flags & FLAG_PAGER_CHARGE == 0`.
    - `kernel/ps/src/multitask/scheduler/scheduling_context/dispatch.rs`: `prepare_grant` skips duplicate `read_dispatch(owner_slot)` when `owner_slot == slot`.
- **Unit tests verified:**
  - Prior to `TEMP_EOI_DIAG` cleanup: Batch F (`kernel-mm --lib charge` 40/40, `kernel-ps --lib process_table` 119/119, `current_identity` 33/33, `frame_publication` 8/8, `dispatch_claim` 33/33, `dispatcher` 11/11) and Batch G (`kernel-mm --lib charge` 40/40, `address_space` 77/77, `kernel-compat --lib tmpfs` passed, `kernel-ps --lib current_identity` passed, `scheduling_context` 23/23).
  - Post-cleanup (this turn): `kernel-hal --lib msi` (`15/15`), `kernel-hal --lib tlb_shootdown` (`10/10`).
- **Perffuzz progression (`RUSTOS_PROFILE=fuzz`, unrestricted `1459/8569`, 8 vCPU, `procs=16`; exact metrics re-parsed from `build/syzkaller/round4[567]*-{syz,guest,debugcon}.log`):**
  - `round45` (Batch F, `sim`, 180 s): `RC=0`, `corpus=208`, `coverage=10299`, `exec=5256 (27/sec)`, `syz_clone p50=501.51ms max=962.64ms (n=118)`, `syz_mount_image$vfat p50=21.45ms max=727.69ms (n=154)`, `ex0e=19`, `ipc-service-reply-timeout=11`. `ProcessTable::spin_lean` and `frame_custody_matches` dropped out of Top 15.
  - `round46` (Batch F, `virtio`, 180 s): `RC=0`, `corpus=168`, `coverage=8835`, `exec=4174 (21/sec)`, `syz_clone p50=570.20ms max=1205.48ms (n=98)`, `syz_mount_image$vfat p50=13.42ms max=641.08ms (n=125)`, `ex0e=22`, `ipc-service-reply-timeout=11`.
  - `round47c-1` (Batch G + EOI diag, `sim`, 90 s): `RC=0`, `corpus=161`, `coverage=8514`, `exec=3938 (39/sec)`, `syz_clone p50=521.39ms max=1714.58ms (n=49)`, `syz_mount_image$vfat p50=29.83ms max=531.34ms (n=60)`, `ex0e=6`, `ipc-service-reply-timeout=10`. All 5 Batch G targets dropped out of Top 12 (`first_user_page_with_residency`, `unmap`, `root_admits`, `tmpfs`, `PhysAllocatorState`).
  - `round47c-2` (same build, `sim`, 90 s): `RC=0`, `corpus=144`, `coverage=9205`, `exec=3696 (36/sec)`, `syz_clone p50=489.22ms max=869.94ms (n=74)`, `syz_mount_image$vfat p50=20.16ms max=566.58ms (n=69)`, `ex0e=4`, `ipc-service-reply-timeout=10`.
  - `round47e-1` (`x2APIC`, no `hlt`, `sim`, 60 s): `RC=0`, `corpus=141`, `coverage=8567`, `exec=2864 (40/sec)`, `syz_clone p50=595.35ms max=826.73ms (n=18)`, `syz_mount_image$vfat p50=25.44ms max=631.91ms (n=62)`, `ex0e=17`.
  - `round47f-1..6` (forced `xAPIC` MMIO, `sti; hlt`, `sim`, 6×60 s): all `RC=0` (`37–41/sec`); `round47f-6`: `corpus=142`, `coverage=9424`, `exec=2796 (39/sec)`, `syz_clone p50=459.77ms max=684.79ms (n=37)`, `syz_mount_image$vfat p50=14.43ms max=514.31ms (n=60)`, `ex0e=19`, `ipc-service-reply-timeout=10`.
  - **Noise floor reached:** remaining top sites are fuzz-only `kcov` (`~65K–71K`), `current_identity::read_state` (`~80K`), CPU-local `current_cpu_task_slot` (`~78K`), `CpuDispatchTurn::original_current` (`~58K`), and `PhysAllocatorState` (`~23K`, down from `306K` in `round37`).
- **Unresolved root cause — `tlb-ack-liveness-timeout` isolated to stuck read-only `ISR7` without IDT handler entry (likely host KVM/`cloud-hypervisor`):**
  | Run | Mode | Idle | Result | Vector / Key Evidence |
  | --- | --- | --- | --- | --- |
  | `round47` | `x2APIC` | `sti; hlt` | FAIL 4 s | `target=2 gen=2908 ppr=0xe0 isr7=0x2 (0xe1) irr7=0x7 if=1` |
  | `round47b-1` | `x2APIC` | `sti; hlt` | FAIL 8 s | `target=0 gen=3802 ppr=0xe0 isr7=0x2 (0xe1) irr7=0x6 eoi_cnt=20916 eoi_b=0x4` (truncated before `eoi_a`) |
  | `round47c-3` | `x2APIC` | `sti; hlt` | FAIL 80 s | `target=0 gen=31743 ppr=0xe0 isr7=0x4 (0xe2) irr7=0x3 eoi_cnt=383623 eoi_b=0x4 eoi_a=0x0 eoi_stuck=0 tlb=12138/12138 tlb_isr_in=0x2` |
  | `round47d-1` | `x2APIC` | `sti; hlt` | FAIL 2 s | `POST-HLT cpu=6 isr7=0x2 irr7=0x5 ppr=0xe0 irq_d=0 lock_d=0 eoi=5027 b=0x1 a=0x0 stuck=0 tlb=1674/1674 tmr=1245/1245` (no NMI) |
  | `round47e-2` | `x2APIC` | `sti; pause; cli` | FAIL 22 s | `PRE-HLT cpu=6 isr7=0x2 irr7=0x4 ppr=0xe0 irq_d=0 lock_d=0 eoi=17714 b=0x1 a=0x0 stuck=0 tlb=4075/4075 tmr=6007/6007` (no `hlt`, no NMI) |
  | `round47f-1..6` | `xAPIC` MMIO | `sti; hlt` | 6×60 s PASS | `37–41/sec`, 360 s clean |
  | `round47g-sim` | `xAPIC` MMIO | `sti; hlt` | FAIL 54 s | `POST-HLT cpu=3 isr7=0x2 irr7=0x4 ppr=0xe0 irq_d=0 lock_d=0 eoi=79358 b=0x1 a=0x0 stuck=0 tlb=8950/8950 tmr=12922/12922` (no NMI) |
  | `round48-vgif0-1..3` | `xAPIC` MMIO (`vgif=0 vnmi=N halt_poll_ns=0`) | `sti; hlt` | 2×180 s PASS, #3 FAIL 1 s | `POST-HLT cpu=0 isr7=0x2 irr7=0x5 ppr=0xe0 irq_d=0 lock_d=0 eoi=6142 b=0x2 a=0x0 stuck=0 tlb=768/768 tmr=3204/3204` (`0xe1 -> 0xe1` on BSP) |
  | `round49-lta0-1` | `xAPIC` MMIO (`lapic_timer_advance=N vgif=0 vnmi=N halt_poll_ns=200000`) | `sti; hlt` | FAIL 122 s | `POST-HLT cpu=7 isr7=0x2 irr7=0x4 ppr=0xe0 irq_d=0 lock_d=0 eoi=138021 b=0x2 a=0x0 stuck=0 tlb=14371/14371 tmr=28177/28177` (`0xe1 -> 0xe1`) |
  - Eliminated guest suspects: not timer-only (`0xe1` and `0xe2` both stick), not `local_apic_eoi` (`stuck=0`, `a=0x0`), not IDT handler exits (`tlb_in==tlb_out` and `tmr_in==tmr_out` on every failure), not NMI, not `sti; hlt`, and not `x2APIC`-only. Also eliminated host `vgif=1`, `vnmi=Y`, `halt_poll_ns=200000`, and `lapic_timer_advance=Y` (`round49-lta0-1` reproduced at 122 s), and audited `kernel/hal/src/interrupt_stubs.rs`, `tlb_shootdown_interrupt_handler` + `__sanitizer_cov_trace_pc` disassembly, `IDT` mutation sites, and `tools/cloud-hypervisor/v55.0-rustos.patch` file list (no LAPIC/vCPU edits). No fake extra EOI workaround was added; permanent zero-overhead cold-path NMI APIC snapshot stays armed.
  - Next decisive diagnostic (stop guessing `modprobe` knobs): privileged `ftrace` ring-buffer capture of `kvm_inj_virq`, `kvm_apic_accept_irq`, `kvm_eoi`, `kvm_apic_ipi`, `kvm_entry`, `kvm_exit` during a repro, to prove whether KVM leaves `0xe1`/`0xe2` in `ISR` without delivering it or the guest actually enters the handler before `TEMP_TLB_IN`.
- **Final default (non-fuzz) build & 5/5 offline KVM smokes (`cargo xtask build`, `total=3.069s`; all `kvm-smoke --no-build`, `KVM_RUSTOS_MEMORY_MIB=4096`, `--rustos-vcpus 8`, `--gui-dvm-surfaces --dvm-gpu-rpc`, no `--dvm-network-shmem`; `ALL_SMOKES_FAIL=0`):**
  - `--chrome-gpu-launch-probe` (`/tmp/os-probe-copy.img`, removed): `RC=0`, `elapsed_ms=1814`, `Chrome offline WebGL2: 8 fenced virgl frames, exact readback and PRIME scanout pixels; no DRM submission errors` (`build/kvm/runtime-traces/kvm-1798433942308-21042-0.jsonl`).
  - `--mesa-virgl-probe`: `RC=0`, `elapsed_ms=182`, virgl capsets `0x6` (`kvm-1798433954321-21231-0.jsonl`).
  - `--app-dmabuf-probe --app-dmabuf-virtio-gpu`: `RC=0`, `elapsed_ms=201`, `mode=virtio-gpu/virgl direct DMA-BUF zero-copy + native sync_file fence` (`kvm-1798433968350-21385-0.jsonl`).
  - `--min-ui-fps 50`: `RC=0`, `elapsed_ms=338` (`kvm-1798433981201-21522-0.jsonl`).
  - `--gpu-pool-mib 256 --gpu-pool-probe` (`RUSTOS_DVM_OUT=driver-domains/linux/out-sim`): `RC=0`, `elapsed_ms=236`, `P1..P8 passed over a 256 MiB window (4104 pool pages, 0 node fallbacks; close-while-mapped intact; forced revoke SIGSEGV); the DVM attested the simulator image and the window` (`kvm-1798433991886-21695-0.jsonl`).
- **Remaining / deferred / unverified:**
  - `tlb-ack-liveness-timeout` host KVM/VMM A/B test (`vgif=0`, `halt_poll_ns=0`, `lapic_timer_advance=0`) requires privileged host access (`sudo`).
  - `FORK_EXECUTORS = 8` intentionally kept; `retirement_cleanup/executor.rs:63` (`Fence::fill()`), `EndpointObject`, `FUTEX_WAITERS`, `KernelAllocator::alloc`, and `vfsd --bins` (14 pre-existing `no_std` errors) unchanged.
  - `formal/verify-all.sh --profile pr` is unsealed for this tree; live interactive Chrome YouTube/WebGL was not run; working tree is uncommitted (no commit/push authorized).

## Global-Lock / False-Sharing Overhaul (Batches A–E, `round37`–`round44`) — 2026-12-28 (unsealed, no commit)

- **Implemented permanent structural refactors (temporary per-tick `TIMER_DIAG_*`/ISR7 probe removed; verified clean via `rg`):**
  - **Batch A (Distributed Dekker TLB gate, batch frame free, `range_query` word scan):**
    - `kernel/hal/src/arch/tlb_shootdown.rs`: replaced global `GATE: AtomicU64` with `GLOBAL_GATE: CachePadded<AtomicBool>` + `SHARED_ACTIVE: [CachePadded<AtomicU64>; MAX_SUPPORTED_CPUS]` (`HoldKind::SharedGate { slot }`); `begin_address_space_retirement(root)` uses `acquire_space(root_raw)` with `MutationScope::Global`. Updated `formal/concurrency-triangle.toml` and `formal/loom-proof-kernel/src/tlb_concurrency_tests.rs` / `formal/shuttle-proof-kernel/src/tlb_concurrency_tests.rs`.
    - `kernel/mm/src/memory/phys/frame_cache.rs` (`128 -> 256` cap, `32 -> 64` batch), `kernel/mm/src/memory/phys.rs` + `api.rs` (`free_frames_batch`), `kernel/ps/src/user/memfd.rs` (`free_backing_frames`, `FREE_BATCH_FRAMES = 256`).
    - `kernel/mm/src/memory/address_space/range_query.rs`: 4-entry `AtomicU64` batch scan.
  - **Batch B (Sharded `PhysPool`, per-CPU `DOMAIN_BANKS`, 16-shard `RTC_SLEEP_WAITERS`):**
    - `kernel/ps/src/multitask/scheduler/scheduling_runtime.rs` + `domain_tests.rs`: split per-CPU `DOMAIN_BANKS` out of `DOMAIN_BUDGETS`.
    - `kernel/hal/src/arch/rtc.rs`: 16-shard `#[repr(C, align(64))] SleepWaiterShard` indexed by Fibonacci hash of `task_id`.
    - `kernel/mm/src/memory/phys.rs` + `phys/{bitmap,allocator_state,frame_cache,boot_init,zero_pool_ops}.rs`: up to `MAX_PHYS_SHARDS = 8` disjoint 16 MiB-aligned (`PHYS_SHARD_ALIGN_FRAMES = 4096`) `PhysShard`s, single-shard fallback for small test pools, cross-shard `claim_fixed_range` with rollback.
  - **Batch C (`LEAF_STOCK`, `lockdep` padding, 256 TLB stripes, `cow.rs` no-flush, unlocked alloc/zero):**
    - `kernel/mm/src/memory/charge.rs`: replaced `ROOT_STOCK` with packed per-CPU `LEAF_STOCK: [LeafStock; MAX_TRACKED_CPUS]` (`[epoch:32 | (group+1):12 | count:20]`), 64 B-aligned `STOCK_CONFIG_GEN`, and `bump_config_gen_and_drain()` on config updates; updated `admission_wiring_tests` byte bounds (`400 -> 600`, `200 -> 300`).
    - `kernel/nucleus-core/src/util/lockdep/{work_budget,scheduler_diag}.rs`: `CachePadded` / `#[repr(C, align(64))]` on per-CPU counters and witness rows; `kernel/ps/src/multitask/resource_wait_table.rs`: `CachePadded` on `epochs` and `waiting_count`.
    - `kernel/hal/src/arch/tlb_shootdown.rs`: raised `STRIPES` `64 -> 256` with mixed hash, dropped redundant `fence(SeqCst)` immediately after `SHARED_ACTIVE[slot].fetch_add(1, SeqCst)`.
    - `kernel/mm/src/memory/address_space/pager_fault_mapping/cow.rs`: `finish_without_flush()` on `0 -> present` success paths; `address_space.rs` + `huge.rs`: allocate and zero 4 KiB batches / 2 MiB huge runs outside `mutation` lock, reacquiring only to install PTEs/PDEs.
  - **Batch D (Bounded-chain memcg stock, linearizable `usage()`, 12 per-CPU paddings, lock-free PID lookups, 16-shard `local_wait`):**
    - `kernel/mm/src/memory/charge.rs`: added `BOUNDED_STOCK_BATCH = 64` (256 KiB) in `try_refill_stock_chain` for `loaderd`-bounded app jobs (`memory.max` / `memory.high`), `drain_leaf_stock_for_ancestor` retry before firing `max_events`, and `would_admit` relaxed fast-path (calls exact `usage(cursor)` only when `limit != UNLIMITED && raw_usage + pages > limit`).
    - Added `#[repr(C, align(64))]` / `CachePadded` (plus relaxed read-before-CAS in `dispatch_priority.rs`) across 12 per-CPU structures: `scheduler/{dispatch_priority,ipc_lane,execution_interval,runqueue_policy,sync_handoff,dispatch_policy}.rs`, `scheduler/stack_resources/cpu_leases.rs`, `cpu_local/dispatch_turn.rs`, `nucleus-core/src/util/lockdep/preemption/dispatch.rs`, `hal/src/arch/timer.rs`, `ps/src/multitask/{irq,mod}.rs`.
    - `kernel/ps/src/multitask/process_table/{identity,jobs}.rs`: extracted `find_published_live_slot_by_pid` and added lock-free `published_live_process_identity_by_pid` / `published_process_job_by_pid` fast paths (with locked fallback).
    - `kernel/ps/src/user/local_wait.rs`: sharded 8192-slot `REGISTRY` into 16 `CachePadded<TrackedSpinLock<Registry>>` shards of 512 slots each (zero lock nesting).
  - **Batch E (`current_identity::read_task_id` + cleanup):**
    - `kernel/ps/src/multitask/current_identity.rs`: added `read_task_id(slot) -> Option<(Option<u64>, bool)>` (3 loads vs 14) wired into `current.rs`, `scheduler/task_directory.rs`, and `scheduler/activation.rs`; removed `unused_mut` warning in `charge.rs`.
  - **Permanent cold-path NMI APIC diagnostic (zero steady-state overhead):**
    - `kernel/hal/src/arch/msi.rs`: `APIC_DELIVERY_MODE_NMI`, `send_nmi_ipi`, `read_nmi_apic_snapshot() -> [u64; 7]` (`id, tpr, ppr, svr, isr7, irr7, cr8`).
    - `kernel/hal/src/arch/tlb_shootdown.rs` + `idt/handlers.rs`: lock-free `capture_nmi_diagnostic` printed inside `fail_ack_liveness_timeout`.
- **Real bugs caught & fixed in this batch:**
  - `charge::leaf_stock_total_for(target)`: removed erroneous `target == 0 ||` that subtracted disjoint test root stock from `usage(0)`.
  - `charge::usage(index)` linearizability race: `saturating_sub` could transiently return `0` during a concurrent stock spill/drain (unsafe for `process_table/jobs.rs:464` dead-job slot reuse). Fixed with `STOCK_DRAIN: DrainState { active, seq }` + `DrainGuard` and retry loop.
  - Pre-existing test-group collision (`25..=29`) between `charge.rs` and `frame_descriptor_ledger/tests.rs`: moved `concurrent_reservations_obey_shared_and_ancestor_limits_and_refund` to `(200,201,202),(203,204,204)`.
- **Unit, Loom & Shuttle tests verified:**
  - `kernel-mm --lib` (`280/280`), `charge` (`40/40`, 5× consecutive clean runs after `DrainGuard`), `nucleus-core --lib lockdep` (`27/27`), `kernel-hal --lib tlb_shootdown` (`10/10`), `rtc` (`17/17`), `timer` (`5/5`), `msi` (`15/15`), `kernel-ps --lib process_table` (`119/119`), `task_directory` (`9/9`), `resource_wait` (`4/4`), `domain_tests` (`5/5`), `local_wait` & `current_identity`/`activation` green; Loom `tlb_gate_excludes_global_from_shared_mutations` (`1/1`) and Shuttle `tlb_gate_excludes_global_from_shared_mutations_pct` (`1/1`).
- **Fuzz progression (`RUSTOS_PROFILE=fuzz`, unrestricted `1459/8569`, 8 vCPU, `procs=16`):**
  - `round37` (Batch A, `virtio`, 180 s): `RC=0`, `corpus=218`, `cov=9799`, `exec=4718 (24/s)`, `syz_clone p50=609.88ms`, `syz_mount_image$vfat p50=18.04ms`; top `PhysAllocatorState` `306,108`, `charge::try_charge` `455,357`, `DomainBudgetRuntime` `35,353`.
  - `round38` (Batch A, `sim`, 8 s): **FAILED** `tlb-ack-liveness-timeout` (`sender=5 target=3 apic=0x3 gen=4367`). `round38b-1..3` (3×180 s, `sim`): all `RC=0` (540 s clean).
  - `round39` (Batch B, `virtio`, 180 s): `RC=0`, `corpus=186`, `cov=9078`, `exec=4889 (25/s)`, `syz_clone p50=616.78ms`, `syz_mount_image$vfat p50=41.71ms`, `ipc_slow p50=417ms`. `PhysAllocatorState`, `DomainBudgetRuntime`, and `RTC_SLEEP_WAITERS` dropped out of Top 12. (Note: `round39` debugcon predated the NMI APIC snapshot rebuild; later rounds matched their exact `nucleus.elf`.)
  - `round40` (Batch B, `sim`, 3 s): **FAILED** `tlb-ack-liveness-timeout` (`sender=5 target=3 apic=0x3 gen=1404`, `nmi=true rip=0xffff8153502a2e94` = `idle_wait_iteration`, `if=1`). `round40b-1..4` (4×120 s, `sim`): all `RC=0` (480 s clean); `round40b-3` showed `acquire_space` `407,277`, `charge::try_charge` `180,944`, `ProcessTable` `55,143`, `syz_mount_image$vfat p50=33.28ms`.
  - `round41` (Batch C, `virtio`, 77 s): **FAILED** (`build/syzkaller/round41-debugcon.log`: `77 s`, `!PANIC-SITE:00000643:kernel/hal/src/arch/tlb_shootdown.rs`; peak `corpus=154 coverage=8901 exec total=3125 (39/sec)`). Captured full NMI APIC snapshot before subsequent boots overwrote `build/kvm/rustos-debugcon.log`:
    `sender=6 target=5 apic=0x5 gen=25341 mutation_root=0x0 active_root=0x1643000 pending=0x40 preempted=0x0 pv_flush=true target_lock_depth=0 target_irq_depth=0 sender_lock_class=None nmi=true rip=0xffff8159892a31d4 rflags=0x282 if=1 rsp=0xffff81598ad96400 cs=0x8 cr3=0x1643000 aid=0x5 tpr=0x0 ppr=0xe0 svr=0x1ff isr7=0x4 irr7=0x3 cr8=0x0`
    (`0x8a31d4` = `idle_wait_iteration` right after `sti; hlt`). `acquire_space` and `charge::try_charge` dropped out of Top 12, exposing `charge::usage` `484,372` (fixed immediately in `would_admit`).
  - `round42` (Batch C + `would_admit` fix + temporary ISR7 probe, `virtio`, 180 s): `RC=0`, `corpus=184 coverage=9099 exec total=5027 (26/sec)`, `syz_clone p50=572.19ms`, `syz_mount_image$vfat p50=18.42ms`, `mmap p50=22.15ms`, `mkdirat p50=4.18ms`, `ipc_slow p50=390ms max=1543ms`; `charge::usage` gone, exposed `charge::try_charge` `143,775` (from `loaderd` bounded jobs) and `original_current` `100,283`.
  - `round42b` (same build, `sim`, 180 s): `RC=0`, `corpus=196 coverage=9156 exec total=5226 (27/sec)`, `syz_clone p50=581.11ms`, `syz_mount_image$vfat p50=21.57ms`, `mkdirat p50=3.18ms`, `openat$md_sysfs p50=3.11ms`.
  - `round43` (Batch D + temporary ISR7 probe, `virtio`, 180 s): `RC=0`, `corpus=167 coverage=9177 exec total=4881 (25/sec)`, `syz_clone p50=634.16ms`, `syz_mount_image$vfat p50=34.87ms`, `mmap p50=18.49ms`, `mkdirat p50=2.10ms`, `openat$md_sysfs p50=2.49ms`, `ipc_slow p50=370ms max=1117ms`; **`charge::try_charge` gone (`< 37,099`)**, `original_current` `37,099` (`-63%`), `ProcessTable` `45,435`, `acquire_space` `58,052`.
  - `round44` (Batch E + `DrainGuard` + temporary ISR7 probe, `sim`, 180 s): `RC=0`, **`corpus=200 coverage=9465 exec total=5328 (28/sec)`**, `syz_clone p50=562.61ms (max=987.29ms)`, **`syz_mount_image$vfat p50=14.33ms` (`-56.9%` vs `round40b-3`)**, **`openat$md_sysfs p50=1.53ms` (`-50.8%` vs `round42b`)**, `mkdirat p50=2.75ms`. Top remaining: `ProcessTable::spin_lean` `197,006` (one 2.48 ms `linkat` spin = 59,330 pauses), `root_admits` `168,827` (read-only relaxed load), `read_state` `204,279`, `acquire_space` `83,761`, `frame_custody_matches` `82,607`, `PhysAllocatorState` `66,993`, `dispatch_priority` `52,753`, `original_current` `38,177`.
- **Open root-cause diagnosis — `tlb-ack-liveness-timeout` (NOT proven fixed):**
  - In `round41`, CPU 5 (`x2APIC` mode, `TSC_DEADLINE`) was halted in `idle_wait_iteration` with `if=1`, `target_irq_depth=0`, `target_lock_depth=0`, and **`ppr=0xe0 isr7=0x4 irr7=0x3`**: vector `0xe2` (`LOCAL_TIMER_VECTOR`) remained stuck in `ISR7`, raising `PPR=0xe0` and masking both `0xe0` (`RESCHEDULE_IPI_VECTOR`) and `0xe1` (`TLB_SHOOTDOWN_IPI_VECTOR`) pending in `IRR7`.
  - Disassembly of `timer_interrupt_dispatch` confirmed all 5 return paths execute `arm_next_edge() -> local_apic_eoi() (wrmsr(0x80b, 0)) -> IrqContextGuard::drop -> ret`; nothing in Rust writes `CR8`/`TPR` or sends `0xe2` via ICR.
  - `round42`–`round44` ran **720 s clean** with zero `eoi-left-timer-isr7`, `idle-stuck-timer-isr7`, or `tlb-ack-liveness-timeout` hits, which does **not** rule out a ~1/600 s race or KVM/`cloud-hypervisor` `x2APIC` + `TSC_DEADLINE` + `hlt` quirk (note `local_apic_eoi` emits `wrmsr(0x80b, 0)` with no trailing `mfence`/`lfence`). Temporary per-tick probe is removed; zero-overhead cold-path NMI APIC snapshot stays permanently armed.
- **Final default (non-fuzz) build & 5/5 offline KVM smokes (`cargo xtask build`, `total=3.229s`; all `kvm-smoke --no-build`, `KVM_RUSTOS_MEMORY_MIB=4096`, `--rustos-vcpus 8`, `--gui-dvm-surfaces --dvm-gpu-rpc`, no `--dvm-network-shmem`; `ALL_SMOKES_FAIL=0`, `GIT_DIFF_CHECK_RC=0`, `/tmp/os-probe-copy.img` and `/tmp/smoke-*.log` removed):**
  - `--chrome-gpu-launch-probe` (`/tmp/os-probe-copy.img`): `RC=0`, `elapsed_ms=1834`, `chrome_bad_hits=0` (`build/kvm/runtime-traces/kvm-1798395573336-384525-0.jsonl`).
  - `--mesa-virgl-probe`: `RC=0`, `elapsed_ms=450`, virgl capsets `0x6` (`kvm-1798395585538-384782-0.jsonl`).
  - `--app-dmabuf-probe --app-dmabuf-virtio-gpu`: `RC=0`, `elapsed_ms=506` (`kvm-1798395595043-384920-0.jsonl`).
  - `--min-ui-fps 50`: `RC=0`, `elapsed_ms=341`, `fps_proof=True` (`kvm-1798395608615-385058-0.jsonl`).
  - `--gpu-pool-mib 256 --gpu-pool-probe` (`RUSTOS_DVM_OUT=driver-domains/linux/out-sim`): `RC=0`, `elapsed_ms=213`, `P1..P8 passed over a 256 MiB window (4104 pool pages, 0 node fallbacks; close-while-mapped intact; forced revoke SIGSEGV)` (`kvm-1798395619838-385204-0.jsonl`).
- **Remaining / deferred / unverified:**
  - `ProcessTable` still serializes write/lifecycle/census/`vfs_description` operations (only live PID identity/job lookups are lock-free; `round44` hit one 2.48 ms `linkat` spin).
  - `EndpointObject` and `FUTEX_WAITERS` unchanged (`FUTEX_WAITERS` stayed outside Top 12 and requires dual-key `FUTEX_REQUEUE` lock ordering); `KernelAllocator::alloc` (`~52K–53K` in `mknodat`/`symlinkat`, already behind 2 KiB per-CPU magazines).
  - `FORK_EXECUTORS = 8` keeps `ipc slow p50 ~370–417ms` under 16-proc fork saturation.
  - `formal/verify-all.sh --profile pr` is unsealed for this tree (expected unsealed-PR warnings on multi-vCPU smokes), live interactive Chrome YouTube/WebGL was not run, and no commit/push is authorized.

## Five Long-Term Architectural Improvements (`round35`–`round36`) — 2026-12-28 (unsealed, no commit)

- **Implemented all 5 architectural items:**
  1. **Decoupled `kernel_stack` TLB shootdowns from `GATE_EXCLUSIVE`:** replaced `Hold.exclusive: bool` with `enum HoldKind { SharedGate, ExclusiveGate, KernelGlobal }` and added `begin_kernel_global_reclaim()` / `acquire_kernel_reclaim()` in `kernel/hal/src/arch/tlb_shootdown.rs` (acquires `GLOBAL_LOCK` only, never asserts `GATE_EXCLUSIVE`, keeps `GLOBAL_SCOPE` shootdown and exact ack wait); exported in `kernel/hal/src/api.rs` and wired into `Drop for KernelStack` in `kernel/mm/src/memory/kernel_stack.rs`. Updated source witness test `global_gate_is_cleared_before_releasing_its_owner_lock` to cover all 3 `HoldKind` branches.
  2. **Per-CPU pre-charged stock for unlimited `ROOT_JOB` (`GROUPS[0]`):** added 64 B-aligned `ROOT_STOCK: [RootStock; MAX_TRACKED_CPUS]` (`ROOT_STOCK_BATCH = 128`, `ROOT_STOCK_HIGH = 256`) and exact `usage(0)` / limit-change drain in `kernel/mm/src/memory/charge.rs`, plus test `root_job_stock_tracks_exact_usage_across_spill_and_limit_change`. Follow-up after `round35b`: `would_admit` now reads `current.usage.load(Ordering::Relaxed)` directly when `cursor == 0 && limit == UNLIMITED` instead of scanning all `ROOT_STOCK` slots. (`StagedFrames::allocate` in `kernel/ps/src/user/memfd.rs` was already batched at `STAGE_BATCH_FRAMES = 64`.)
  3. **1-pass `fork` walk + lazy huge demotion + lazy child PT ensure + `FORK_EXECUTORS = 8`:** extracted `demote_huge_pde_locked` in `kernel/mm/src/memory/address_space/huge.rs`; replaced `owned_leaf_table_pages` with `prepare_fork_leaf_table_pages` in `kernel/mm/src/memory/address_space/pager_fault_mapping.rs` (single `PML4 -> PDPT -> PD` walk, lazily takes `demote_mutation` only when a huge PDE exists); removed the separate `demote_user_huge_pages` pass and lazily ensured child PTs only on the first owned leaf in `kernel/mm/src/memory/address_space.rs`; raised `FORK_EXECUTORS` from `4 -> 8` in `services/syscalld/src/fork_lane.rs`.
  4. **Unified `SlotState` row-summary predicates + `CachePadded` bitmaps:** wrapped the 5 retirement bitmaps in `CachePadded<AtomicU64>` and deduplicated iterators via `mask_slots` in `kernel/ps/src/multitask/task_table.rs`; added `KernelState::is_claimable`, `Record::claimable_origin`, `RowSummary`, and unified `SlotState` predicates in `kernel/ps/src/multitask/scheduler/retirement_cleanup.rs` and `{busy,kernel_ack,producer,reuse}.rs`, plus transition test `row_summary_matches_every_claim_and_reuse_predicate_across_transitions`.
  5. **`vfsd` `write_maps` clean-only LRU + dirty pinning:** added `insert_pinned_clean_lru` (+ unit test `clean_lru_evicts_oldest_clean_and_keeps_all_dirty_pinned`) in `services/vfsd/src/lru.rs`, added `write_maps_lru: LruIndex<CacheKey>` in `services/vfsd/src/storage_owner.rs`, and wired `mount_lifecycle.rs` (`MAX_CLEAN_WRITE_MAPS = 64`), `state_checkpoint.rs`, `mount_open_close.rs`, `shared_backing.rs`, and `write_flush.rs`.
- **Unit tests verified (before final fuzz/default builds):** `kernel-hal -- tlb_shootdown` (`10/10`), `kernel-mm -- charge` (`38/38`), `kernel-mm` (`116/116`), `kernel-ps -- retirement_cleanup terminal_publication task_table reaper` (`55/55`), `syscalld --lib` (`80/80`), `vfsd --lib` (`365/365`, 1 ignored). (`vfsd --bins` still has 14 pre-existing unrelated `no_std` errors; not touched.)
- **Fuzz re-verification (`RUSTOS_PROFILE=fuzz`, `1459/8569`, 8 vCPU, `procs=16`):**
  - **`round35` (`pool=virtio`, before `would_admit` fix): FAILED at ~4 s** with `!PANIC-SITE:000005d1:kernel/hal/src/arch/tlb_shootdown.rs` (`tlb_shootdown.rs:1489`, `tlb-ack-liveness-timeout: sender=6 target=7 apic=0x7 gen=3224 mutation_root=0x0 active_root=0x163a000 pending=0x40 preempted=0x0 pv_flush=true target_lock_depth=0 target_irq_depth=0 sender_lock_class=None`). Did **not** reproduce in standalone 30 s, `round35b` (60 s), `round35c` (180 s), or `round36` (180 s) — 450 s clean total. Matches the pre-existing rare timeout note in `formal/coverage/release-proof-gaps.md:545`; if it recurs, capture CPU 7 RIP / test reverting `HoldKind::KernelGlobal`.
  - **`round35b` (60 s, `pool=virtio`, before `would_admit` fix):** `RC=0`, `corpus=123`, `cov=8,590`, `exec=2,618 (37/s)`, `ex0e=19`, `ipc_timeouts=10`, `syz_clone p50=496.89ms`; exposed `charge::would_admit` hotspot (fixed immediately).
  - **`round35c` (180 s, `pool=virtio`, after `would_admit` fix):** `RC=0`, `corpus=191` (vs `round33b` `180`, `+6.1%`), `cov=9,399` (vs `9,538`), `exec=4,728 (24/s)` (vs `4,746`), `dvm_stderr_bytes=0`, `ipc_timeouts=11`, `ex0e=4`. `tlb_shootdown::begin_address_space_mutation` **`501,922 -> 48,171` (`-90.4%`)**; `charge::would_admit` gone; `mmap p50=2.09ms` (`n=3`), `syz_clone p50=661.03ms` (vs `round33b` `656.27ms`, `round33` `756.23ms`). **Tradeoff:** `ipc slow p50` **`173ms -> 427ms`** (`max 980 -> 1495ms`).
  - **`round36` (180 s, `pool=sim`, `out-sim`, after `would_admit` fix):** `RC=0`, **`corpus=246`** (vs `round34` `192`, **`+28.1%`**), **`exec=6,241 (32/s)`** (vs `4,875 (25/s)`, **`+28.0%`**), `cov=9,492` (vs `9,422`), `dvm_stderr_bytes=0`, `ipc_timeouts=11` (vs `12`), `ex0e=24`. `tlb_shootdown::begin_address_space_mutation` **`1,639,323 -> 314,131` (`-80.8%`)**; **`mmap p50` `11.36ms (n=21) -> 3.74ms (n=11)` (`-67.1%`)**; **`syz_clone p50` `597.65ms -> 553.82ms` (`-7.3%`)**. **Tradeoff:** `ipc slow p50` **`189ms -> 321ms`** (`max 588 -> 1337ms`). Top remaining `round35c`/`round36` symbols resolved against `build/profiles/fuzz/image/nucleus.elf`: `tlb_shootdown::begin_address_space_mutation`, `PhysAllocatorState::spin_lean`, `IdentityWriter::spin_lean`, `kcov::append_ring3_pc_batch`, and `charge::try_charge` (`round35c` top 3 `6f*` = `188,618`; `round36` top 3 `6f*` = `400,030`; prior fuzz ELF was overwritten before summing every `6f0*` offset of `round33b`/`round34`).
  - **`round36` `!EX:0e` offsets checked via `objdump` on `syz-executor`:** `0x5b90f` (`puff_codes` unmapped read after `syz_mount_image$vfat`), `0x587b7`/`0x5873f`/`0x58791`/`0x58818` (`syz_io_uring_setup` writing `0x0`/`0x8`), `0x5f974`/`0x5f97a`/`0x56dea` (child ENOSYS/null derefs), and `0x7617c` (`execute_one` writing global `running`, `ec=7`, preceded by `tid=5089` syscall `0xa` `mprotect` in `round36`; note `0x7617c` also occurred once in `round33` and `round35c` before/after this batch, logging `pager-user-fault-vma-rejected arg1=0x3` because `syz-executor` has no pager binding).
- **Final default (non-fuzz) signed build & 5/5 offline KVM smokes (`cargo xtask build`, `total=3.588s`; all `kvm-smoke --no-build`, `KVM_RUSTOS_MEMORY_MIB=4096`, `--rustos-vcpus 8`, `--gui-dvm-surfaces --dvm-gpu-rpc`, no `--dvm-network-shmem`, all `RC=0` and `git diff --check` clean):**
  - `--chrome-gpu-launch-probe` (`/tmp/os-probe-copy.img`, removed): `terminal_ms=2245`, `Chrome offline WebGL2: 8 fenced virgl frames, exact readback and PRIME scanout pixels; no DRM submission errors`, `chrome_bad_hits=0` (`build/kvm/runtime-traces/kvm-1798390099044-347353-0.jsonl`).
  - `--mesa-virgl-probe`: `terminal_ms=424`, virgl capsets `0x6` (`kvm-1798390112292-347579-0.jsonl`).
  - `--app-dmabuf-probe --app-dmabuf-virtio-gpu`: `terminal_ms=237`, `virtio-gpu/virgl direct DMA-BUF zero-copy + native sync_file fence` (`kvm-1798390122159-347713-0.jsonl`).
  - `--min-ui-fps 50`: `terminal_ms=281`, `parallel KVM boot passed` (`kvm-1798390136229-347893-0.jsonl`).
  - `--gpu-pool-mib 256 --gpu-pool-probe` (`RUSTOS_DVM_OUT=driver-domains/linux/out-sim`): `terminal_ms=193`, `gpu pool probe: P1..P8 passed over a 256 MiB window (4104 pool pages, 0 node fallbacks; close-while-mapped intact; forced revoke SIGSEGV); the DVM attested the simulator image and the window` (`kvm-1798390147890-348038-0.jsonl`).
- **Remaining / open / unverified:**
  - `round35` transient `tlb-ack-liveness-timeout` (1 hit at ~4 s, unreproduced in 450 s of subsequent fuzz runs).
  - `FORK_EXECUTORS = 8` raises `ipc slow p50` under 16-proc fork saturation (`173 -> 427ms` virtio, `189 -> 321ms` sim); revisit if foreground IPC responsiveness matters more than saturated fork throughput.
  - `kernel/ps/src/multitask/scheduler/retirement_cleanup/executor.rs:63` (`Fence::fill()`) still iterates `busy_slots()` (rare exit-only path).
  - `formal/verify-all.sh --profile pr` is unsealed for this tree (every multi-vCPU smoke emitted the expected unsealed-PR warning), and interactive live Chrome YouTube/WebGL (`gpu_persistent_cache.cc:137` `int3`) was not run; no commit/push authorized.

## Expanded Perffuzz Campaign & Optimizations (`round25`–`round34`, Batches 1–5) — 2026-12-28 (unsealed, no commit)

- **Remaining items fixed & verified:**
  - Rebuilt stale `build/syzkaller/bin/linux_amd64/syz-executor` (`5,088,528` B) and synced into `build/syzkaller/rustos-syz.img` partition 2 (`RUSTOSC`, `/apps/syzexec/syz-executor`), restoring shifted syscall indices (`41/8569 -> 44/8569`: enabled `pread64$rustos_fat`, `inotify_rm_watch`, `sched_yield`, exact `perffuzz-slow` names).
  - Cleaned leftover `/cache/syz-0..3` from `rustos-syz.img` partition 1 (`RUSTOS`).
  - Replaced all 4 `write_maps.clear()` sites (`services/vfsd/src/state_storage/{write_flush,mount_open_close,shared_backing}.rs`) with `insert_write_map`/`remove_write_map` in `mount_lifecycle.rs` (cap 64, prefers evicting non-dirty keys, still calls `clean_cache::retire_hook` when a dirty key's map was previously evicted).
  - Rejected 24-bit packed RGB formats (`66 | 71 | 76 | 84 | 97`) on non-`PIPE_BUFFER` targets inside `validate_resource_create` (`kernel/compat/src/user/sysops/virtgpu_render/uapi.rs`), fixing `round26` `virtio_gpu` `0x1203` (`Unknown format is 66`).
- **Optimization batches landed (all verified by unit tests + before/after fuzz rounds):**
  - **Batch 1 (`round25 -> round26`):** `fence_used: [u64; 4]` bitmap in `kernel/io-manager/src/io/dvm_gpu_rpc.rs`; 4-way unrolled `first_nonzero` in `kernel/mm/src/memory/heap.rs`; 256-slot relaxed `PID_SLOT_HINT` in `kernel/ps/src/multitask/process_table/identity.rs`; lock-free `service_publication_words(...).read_stable(...)` in `kernel/compat/src/user/syscall/linux/ipc_ops/service_calls.rs`.
  - **Batch 2 (`round26 -> round27`):** `O(1)` `published_chunks`/`high_chunk` in `kernel/ps/src/multitask/slot_dir.rs` + direct `get()` hint fast path in `identity.rs`; `TrackedSpinLock::is_locked()` (`kernel/nucleus-core/src/util/lockdep.rs`) checked before `GATE.compare_exchange` in `kernel/hal/src/arch/tlb_shootdown.rs`.
  - **Batch 3 (`round28 -> round29`):** fixed 460 ms `getrandom` DoS by validating `validate_current_user_write_buffer` before ChaCha20 generation + 256->4096 B chunks (`kernel/compat/src/user/syscall/linux/syscalld_ops.rs`); lock-free `service_publication`/`service_endpoint_epoch` in `kernel/compat/src/user/syscall/linux/ipc_ops.rs`; `CATALOG_CACHE` `O(log N)` lookup + `verified: AtomicBool` in `kernel/io-manager/src/storage/boot_volume.rs`.
  - **Batch 4 (`round30 -> round31` & `round33`):** `cleanup_claimable_mask`, `kernel_claimable_mask`, and `deferred_claimable_mask` bitmaps in `kernel/ps/src/multitask/task_table.rs` + `scheduler/retirement_cleanup/{mod,busy}.rs` + `scheduler/terminal_publication.rs`, plus `set_row_mask_bit` skip-if-unchanged helper avoiding redundant RMWs on `TaskChunk`. (`retirement_cleanup` hits dropped `342,865 -> 546`, -99.8%.)
  - **Batch 5 (`round33 -> round33b`):** `#[inline]` on `try_higher_half_addr`/`higher_half_addr` (`kernel/lowlevel/src/address_mapping.rs`) and `with_user_table_entry_atomic`/`read_user_pt_entry_word`/`tagged_child_of` (`kernel/mm/src/memory/address_space/pager_fault_mapping/directory.rs`); hoisted `pd_entries` slice in `demote_user_huge_pages` (`huge.rs`); cached level-1 `&PageTable` in `first_user_page_with_residency` (`range_query.rs`); 4-way chunk skip in `owned_leaf_table_pages` (`pager_fault_mapping.rs`) and Pass 1 (`address_space.rs`); single-pass lazy `[u64; 4]` bitmap in `ProcessTable::release_dead_jobs` (`kernel/ps/src/multitask/process_table/jobs.rs`, removed unused `has_any_member_object`); restricted inline `syscalld` fork to `vfork` (`CLONE_VM | CLONE_VFORK`) in `services/syscalld/src/fork_lane.rs`.
- **Fuzz progression (`RUSTOS_PROFILE=fuzz`, 8 vCPU, `procs=16`, 0 panics / 0 `fuzz-oracle:` / 0 `shared_backing` / 0 `dvm_stderr_bytes` on final runs):**
  - `round25` (`44/8569`, `pool=virtio`, 120 s): `RC=0`, cov `6,777`, exec `3,240` (`24/s`), `contexts_closed=498`.
  - `round26` (`44/8569`, Batch 1 + packed-RGB fix, 120 s): `RC=0`, cov `6,741`, exec `3,389` (`26/s`), `contexts_closed=1,039`, `fence_release_context`/`first_nonzero`/`ServiceEndpointRegistry` gone.
  - `round27` (`44/8569`, Batch 2, 120 s): `RC=0`, cov `5,516`, exec `3,464` (`26–32/s`), `contexts_closed=1,560`, `tlb_shootdown` `-47%`, `read_state` `-65%`, p50 `mmap$rustos_fat_shared` `11.5 -> 1.78 ms`.
  - `round28` (`149/8569`, VFS/memfd/epoll, 180 s): `RC=0`, cov `8,147`, exec `7,633` (`39–69/s`); exposed `getrandom` 460 ms.
  - `round29` (`337/8569`, net/sockets/futex/signals/clone, Batch 3, 180 s): `RC=0`, cov `6,442`, exec `6,199` (`32–42/s`); `getrandom`/`ServiceEndpointRegistry`/`boot_volume` gone, `read_state` `-98.9%`.
  - `round30` (`473/8569`, combined, 180 s): `RC=0`, cov `8,917`, exec `11,349` (`59–65/s`).
  - `round31` (`473/8569`, Batch 4, 180 s): `RC=0`, cov `10,204`, exec `12,828` (`67/s` avg, `92/s` peak), `corpus=272`, `tlb_shootdown` `-88.4%`.
  - `round32` (`pool=sim`, `out-sim`, 120 s): `RC=0`, cov `4,850`, exec `3,922` (`30/s`), `contexts_closed=5,175`, `0` `share_refused`/`refusing buffer`/`REVOKED`/`!EX:`.
  - `round33` (unrestricted `1459/8569`, `pool=virtio`, 180 s): `RC=0`, cov `8,505`, exec `4,358` (`22/s`), `terminal_ms=524`; exposed `syz_clone` `p50=756 ms` (min `128.5 ms`), `clone_user_space_cow_after_demote` `2.25M`, `higher_half_addr` `1.80M`, `syscalld` IPC `p50=672 ms`.
  - `round33b` (unrestricted `1459/8569`, `pool=virtio`, Batch 5, 180 s): `RC=0`, cov **`9,538`** (`+12.1%`), exec `4,746` (`24/s`), `corpus=180`, `terminal_ms=455`; `clone_user_space_cow_after_demote` and `higher_half_addr` gone, `tlb_shootdown` `-63.5%`, `PhysAllocatorState` `-52.3%`, `syscalld` IPC `p50=672 -> 177 ms` (`-73.7%`), `syz_clone` min `128.5 -> 49.1 ms` (`-61.8%`).
  - `round34` (unrestricted `1459/8569`, `pool=sim`, `out-sim`, 180 s): `RC=0`, cov `9,422`, exec `4,875` (`25/s`), **`corpus=192`**, `terminal_ms=426`, `ipc_slow max=588 ms`, `syz_clone p50=597 ms`; `!EX:0e` faults in `round33`/`round33b`/`round34` verified benign child crashes (`syz_io_uring_*` ENOSYS derefs and `syz-executor` `copyin` write to unmapped `0xc000000380`).
- **Final unit tests, default build & 5/5 offline KVM smokes (non-fuzz `cargo xtask build`, `total=3.772s`):**
  - Unit tests: `kernel-lowlevel --lib` (`4/4`), `kernel-mm -- address_space` (`76/76`), `kernel-ps -- retirement_cleanup terminal_publication task_table` (`43/43`), `kernel-ps -- jobs` (`45/45`), `syscalld --lib` (`80/80`); earlier batches verified `vfsd --lib` (`364/364`, 1 ignored), `kernel-compat -- virtgpu_render` (`30/30`), `kernel-io-manager -- dvm_gpu_rpc` (`21/21`), `boot_volume` (`6/6`), `kernel-mm -- memory::heap` (`26/26`), `nucleus-core -- lockdep` (`27/27`), `kernel-hal -- tlb_shootdown` (`10/10`), `kernel-ps -- slot_dir identity` (`93/93`).
  - KVM smokes (`--no-build`, `KVM_RUSTOS_MEMORY_MIB=4096`, `8 vCPU`, all `RC=0`):
    - `--chrome-gpu-launch-probe` (`/tmp/os-probe-copy.img`, removed): `terminal_ms=1825`, 8 fenced virgl frames, **`chrome_bad_hits=0`**.
    - `--mesa-virgl-probe`: `terminal_ms=218`, virgl capsets `0x6`.
    - `--app-dmabuf-probe --app-dmabuf-virtio-gpu`: `terminal_ms=184`, `virtio-gpu/virgl direct DMA-BUF zero-copy + native sync_file fence`.
    - `--min-ui-fps 50`: `terminal_ms=329`, `relay-diag frames=193 pending=0 wakes=195 empty_wakes=2 irqs=196 rescan_hits=0 max_frame_us=4561 log_drops=0`.
    - `--gpu-pool-probe` (`out-sim`, `256 MiB`): `terminal_ms=650`, `GPUPOOL_PROBE done phases=8 ok=8 failures=0` (`P4 reused_bytes=167772160 bos=40 fallbacks=0`, `P8 cache=wc cs_seq=1 working=1 syncobj=ok`).
- **Remaining / unverified:**
  - Under 16-proc oversubscription with `syz_mount_image$vfat` (`memfd` decompression) and ~87 forks/s, `round34` still shows honest contention on `tlb_shootdown` `GATE_EXCLUSIVE` (`kernel_stack` reclaim), `PhysAllocatorState`, `charge::try_charge` (`GROUPS[0]`), and ~9–12 `ipc-service-reply-timeout`/180 s (not bugs or single-call cliffs).
  - `executor.rs:63` (`Fence::fill()`) still iterates `busy_slots()` on a rare exit-only path.
  - Chrome's `gpu_persistent_cache.cc:137` `int3` (live interactive YouTube/WebGL) and `formal/verify-all.sh --profile pr` remain unrun/unsealed; no commit/push authorized.

## Live Chrome/WebGL Crash & Stall Fixes — 2026-12-27 (unsealed, no commit)

- **Addressed all 4 root causes from live Chrome/YouTube/WebGL `kvm-run` crash log (backed up at `/tmp/rustos-debugcon-crash-20261227.log` and `/tmp/linux-dvm-serial-crash-20261227.log`):**
  1. **WebGL `CONTEXT_LOST_WEBGL` (`ENOMEM(12)`) & `VIRTGPU_WAIT_NOWAIT` `EBUSY` log spam:**
     - Raised `RENDER_MAX_GPU_BYTES` (`512 MiB -> 2 GiB`) and `RENDER_MAX_VISIBLE_BYTES` (`128 MiB -> 512 MiB`) in `services/devmgrd/src/render_policy.rs`.
     - Added rate-limited exact quota refusal logs (`objects`/`gpu_bytes`/`visible_bytes`/`map_offset`) and suppressed routine `DRM_IOCTL_VIRTGPU_WAIT` `EBUSY(16)` from the 24-line `virtgpu-render: ioctl failed` cap in `kernel/compat/src/user/sysops/virtgpu_render/state.rs`.
  2. **`inotify_init()` `EIO(5)` & inotify checkpoint replay + `storage-fat::plan_read` stale-entry leak:**
     - Fixed `libs/rustos-user-abi/src/syscall/vfs_wire.rs`: moved `VFS_IPC_OP_INOTIFY_INIT` from `len == 0` into `len <= VFS_IPC_PATH_CAPACITY` (`vfs_inotify_init` returns `"/anon_inode/inotify"`, so `vfs_reply_len` previously turned every `inotify_init()` into `EIO(5)` and leaked the handle). Updated `syscall_tests.rs`.
     - Fixed latent bug in `services/vfsd/src/lib.rs`: `OpenDescriptionCheckpointWire::valid` accepted only `kind` `1..=3`, rejecting `VFS_IPC_HANDLE_KIND_INOTIFY == 4` on replay after a `vfsd` restart; updated to `1..=4` with unit-test assertions.
     - Added rate-limited failure logging in `services/vfsd/src/state_files/read_ops.rs` (`vfs_shared_backing`, skipping routine `ENODEV` on read-only files), which exposed `errno=11 writable=true path=/partitions/C/cache/mesa_shader_cache/index`.
     - Fixed `libs/storage-fat/src/read_map.rs::plan_read`: when `admit_into` evicted a mismatched live entry and returned `RangeError::Stale`, `plan_read` previously dropped `evicted` without invoking `clean_cache_retire` and failed immediately instead of replanning once. Now fires the retire hook outside locks and retries once cleanly.
  3. **`DMA_BUF_IOCTL_{SYNC,EXPORT_SYNC_FILE,IMPORT_SYNC_FILE}` (`390× ENOSYS(38)`):**
     - Implemented real implicit-sync read/write fence custody on `VirtgpuPrimeCapability` (`kernel/ps/src/user/handles/virtgpu_prime.rs`, leaf `TrackedSpinLock<PrimeFences>`, flat `FenceGroup(Vec<SyncFileHandle>)`, monotonic-seq pruning so swapchains never accumulate stale fences or recursive `Arc` chains; shared `combine_fence_states` exported from `kernel/ps/src/user/sync_file.rs` + `kernel/ps/src/api.rs`).
     - Added `dma_buf_ioctl` (`0x4008_6200`, `0xc008_6202`, `0x4008_6203`) with unit-tested Linux UAPI numbers in `kernel/compat/src/user/syscall/linux/service_ops/sync_file.rs` and intercepted `KernelHandle::VirtgpuPrime` in `kernel/compat/src/user/syscall/linux/service_ops/vfs_meta/ioctl_ops.rs`.
  4. **`uiserver` `rebuild_difference_us` & `uiserver-shm-snapshot` (`tid=152`) CPU overhead:**
     - Added `diff_and_commit_full_rebuild` in `services/uiserver/src/gpu_runtime/damage.rs` and wired it into `submit.rs` for `full_rebuild && !used_incremental && self.active && !self.force_full_snapshot && !cold_direct && direct`, eliminating the separate 50 MB `atlas.copy_from_slice(scratch)` pass. Streamed `copy_row_to_atlas` + `finish_atlas_streaming_stores` on `!self.active || self.force_full_snapshot`, and added AVX2 streaming zero clear (`zero_wc_avx2`) in `clear_atlas_for_rebuild` strictly when `cold_direct && direct`.
     - Vectorized `!has_alpha` pixel normalization in `services/uiserver/src/simd.rs` (`set_opaque_alpha_u32`, `copy_xrgb_opaque_bytes_to_uninit_u32`) and wired into `services/uiserver/src/wayland/snapshot.rs` and `wayland.rs`.
- **Verified:**
  - Unit tests: `rustos-user-abi` (`1/1`), `devmgrd -- render_policy` (`2/2`), `vfsd --lib open_description_wire` (`1/1`), `kernel-ps -- virtgpu_prime` (`1/1`), `kernel-compat -- sync_file` (`2/2`), `kernel-compat -- virtgpu_render` (`29/29`), `uiserver` (`48/48` across `simd::tests`, `gpu_runtime_tests`, `gpu_runtime::`), `storage-fat --lib` (`84/84`), `git diff --check` clean.
  - Signed build (`cargo xtask build`, `total=3.792s`) + KVM smokes (all `RC=0`): `--dvm-gpu-rpc --mesa-virgl-probe` (`terminal_ms=459`), `--dvm-gpu-rpc --min-ui-fps 50` (`terminal_ms=428`), `--dvm-gpu-rpc --app-dmabuf-virtio-gpu` (`terminal_ms=334`).
  - `--chrome-gpu-launch-probe` on `/tmp/os-probe-copy.img` (`RC=0` on final run `task-3948`): `inotify_init=0`, `IMPORT_SYNC_FILE=0`, `virtgpu-render:=0`, `Persistent cache error=0`, `!EX:03=0`, `Unable to map Index=0`, `Cannot allocate memory=0`, `Context was lost=0`, `CONTEXT_LOST_WEBGL=0`, `uiserver-shm-snapshot` budget exhaustion `0` (in `task-3920`, down from `53`), `slow gpu submit=1` (`rebuild_difference_us=5056` µs, down from `18` hits / `11941` µs), WebGL cadence `66.15 FPS` (`p50=15.10 ms p95=15.40 ms p99=16.70 ms max=16.80 ms over_25ms=0 over_50ms=0`).
- **Open / unverified:**
  - Chrome's `gpu_persistent_cache.cc:137` `int3` (`0xe19d347`, `Persistent cache error: 2`) did not reproduce in the offline probe; interactive YouTube/WebGL reproduction in a live `kvm-run` window was not run here, and `formal/verify-all.sh --profile pr` remains unsealed.

## Targeted Perffuzz Oracle, FAT32/`MAP_SHARED` & `virtio-gpu` Validation Fixes (`round22`–`round24`) — 2026-12-27 (unsealed, no commit)

- **Oracles & stage diagnostics added:**
  - `fuzz-oracle:` debugcon alerts (16-line cap) for unexpected `inotify_init1` `EIO(5)` (`kernel/compat/src/user/syscall/linux/service_ops/vfs_socket/notify.rs`), `dma_buf_ioctl` `ENOSYS(38)`/`EIO(5)` (`kernel/compat/src/user/syscall/linux/service_ops/sync_file.rs`), and `BO_SHARE` `EAGAIN(11)` (`kernel/compat/src/user/sysops/virtgpu_render/shadow_exec.rs`).
  - `shared_backing` stage logs (`ensure_read_map`, `populate`, `retry_exhausted reason=... attempts=4`) in `services/vfsd/src/state_storage/{posix_ops,shared_backing}.rs`.
- **Fuzz descriptions (`build/syzkaller/`):**
  - Expanded `build/syzkaller/sys/linux/dev_rustos_virtgpu.txt` with `DMA_BUF_IOCTL_{SYNC,EXPORT_SYNC_FILE,IMPORT_SYNC_FILE}`, `CONTEXT_INIT$virgl`, `RESOURCE_CREATE$valid2d`, `EXECBUFFER$fence` (`size=4`, `VIRGL_CCMD_NOP`), and colliding FAT32 `MAP_SHARED` ops on `/partitions/C/cache/syz-{0..3}` (`openat`/`mmap`/`pwrite64`/`pread64`/`ftruncate`/`fsync`). Created `build/syzkaller/round23-targeted.cfg` and `round24-targeted.cfg`.
  - Populated `/cache/syz-{0..3}` (64 KiB each) on `build/syzkaller/rustos-syz.img` partition 2 (`RUSTOSC`, sector `8390656`, mounted as `/partitions/C`).
- **3 root causes reproduced & fixed:**
  1. **`vfsd: shared_backing` `errno=11` (`reason=dirty_key`) on `/partitions/C/cache/mesa_shader_cache/index`:** Reproduced under `RUSTOS_PROFILE=fuzz` Chrome probe (`task-4111`: `stage=retry_exhausted reason=dirty_key attempts=4`). `try_drain_dirty_key` drained dirty pages while leaving `key` in `dirty_keys` and Ring 0 writable clean-cache bindings active, causing `commit_shared_backing_path` to retry on `dirty_key` forever. Added `retire_and_drain_dirty_key` in `services/vfsd/src/state_storage/write_flush.rs` (`clean_cache::retire_hook` freezes `writable_len=0` -> `drain_dirty(..., force=true)` -> `remove_write_map`) and called it from `plan_shared_backing_path` in `services/vfsd/src/state_storage/posix_ops.rs`.
  2. **`virtio_gpu` host error `0x1203` (`Buffer bind flags requre the buffer target but this is target 2`) + cascading `0x1201`:** Caught 1 s into the first `round24` run (`task-4132`). `validate_resource_create` in `kernel/compat/src/user/sysops/virtgpu_render/uapi.rs` did not reject buffer-only `VIRGL_BIND_*` flags (`1<<4, 5, 6, 8, 11, 14, 15`) on non-`PIPE_BUFFER` targets. Added the validation check and unit test `validate_resource_create_rejects_buffer_binds_on_textures`.
  3. **`amdgpu_render::pump()` `PUMP_BUSY` early-return race on `BO_SHARE`:** Added `pump_wait()` + `PumpBusyGuard` in `kernel/compat/src/user/sysops/amdgpu_render.rs`, added `gpu_rpc::has_pool_window()` in `kernel/io-manager/src/api.rs` (so `VERIFY_TRIED_GENERATION` is not stamped before a pool window is advertised), and updated `ensure_pool_share` in `kernel/compat/src/user/sysops/virtgpu_render/shadow_exec.rs` to call `pump_wait()` with bounded retries (up to 3 retries on `EAGAIN`).
- **Verified:**
  - Unit tests: `kernel-compat -- virtgpu_render amdgpu_render sync_file` (`37/37`), `vfsd --lib` (`364/364`, 1 ignored), `storage-fat --lib` (`84/84`), `git diff --check` clean.
  - Fuzz runs (`RUSTOS_PROFILE=fuzz`, `pool=virtio`, 120 s, `procs=16`):
    - `round22`: `RC=0`, cov `5,268`, `4,121` execs (`31/s`), `total_res=73`, `total_exec=2` (0 valid BOs / FAT32 missing).
    - `round23`: `RC=0`, cov `4,877`, `6,085` execs (`46/s`), `total_res=1,643`, `total_exec=295` (`ctx_with_exec=294`), corpus hit `DMA_BUF_IOCTL_SYNC`/`EXPORT_SYNC_FILE`/`SYNC_IOC_MERGE`/`RESOURCE_CREATE$valid2d`/`EXECBUFFER$fence`/`CONTEXT_INIT$virgl`/`PRIME_HANDLE_TO_FD`/`VIRTGPU_MAP`/`inotify_*`, `0` panics / `0` `fuzz-oracle:` / `0` `dvm_stderr_bytes`.
    - `round24` (after all 3 fixes, `RUSTOSC` partition 2): `RC=0`, `terminal_ms=288`, `41/8569` syscalls enabled, cov `5,446`, `6,264` execs (`48/s`), `contexts_closed=2,389`, `total_res=1,675`, `total_exec=437` (`ctx_with_exec=434`), corpus hit `openat/pwrite64/ftruncate/fsync$rustos_fat` + `RESOURCE_CREATE$valid2d`/`EXECBUFFER$fence`/`CONTEXT_INIT$virgl`/`PRIME_HANDLE_TO_FD`/`VIRTGPU_MAP`/`inotify_*`, `0` panics / `0` `fuzz-oracle:` / `0` `shared_backing` / `0` `dvm_stderr_bytes`.
  - Signed default (non-fuzz) build (`cargo xtask build`, `total=3.176s`) + 4/4 KVM smokes (`RC=0`): `--chrome-gpu-launch-probe` on `/tmp/os-probe-copy.img` (`terminal_ms=238`, **`shared_backing_hits=0`**, **`fuzz_oracle_hits=0`**, **`virtgpu_render_hits=0`**), `--mesa-virgl-probe` (`terminal_ms=194`), `--app-dmabuf-virtio-gpu` (`terminal_ms=366`), `--min-ui-fps 50` (`terminal_ms=571`).
- **Open / unverified / latent:**
  - `syz-manager` machine check reported `pread64$rustos_fat`, `inotify_rm_watch`, and `sched_yield` as `not present` despite kernel handlers existing (uninvestigated dispatcher/probe quirk).
  - `mmap$rustos_fat_shared` was enabled in `round24` (`41/8569`) but had `0` corpus entries in 120 s (real Chrome `MAP_SHARED` on `mesa_shader_cache/index` verified clean).
  - `services/vfsd/src/state_storage/{write_flush,mount_open_close}.rs` still do `if self.write_maps.len() >= 64 { self.write_maps.clear(); }` without retiring `dirty_keys` for evicted maps (`retire_and_drain_dirty_key` handles missing `write_maps` safely via `gen=0`, but the eviction policy itself remains a latent cleanup item).
  - `build/syzkaller/rustos-syz.img` partition 1 (`RUSTOS`) still contains leftover `/cache/syz-0..3` from the initial run before targeting partition 2 (`RUSTOSC`).
  - `formal/verify-all.sh --profile pr` remains unsealed; no commit/push requested.

## GPU Passthrough Syzkaller / Syz-PerfFuzz (`round16`–`round20`) & Wave 1–3 Fixes — 2026-12-27 (unsealed, no commit)

- **New fuzz description & harness mode:**
  - Added `build/syzkaller/sys/linux/dev_rustos_amdgpu.txt` (all `AMDGPU_*`, `SYNCOBJ_*`, `SIM_*` ioctls, weighted toward valid GTT/`USWC`/`pad=0`/`gem_va` ops while keeping invalid edge values) and `build/syzkaller/round15-amdgpu-perffuzz.cfg` (`procs=16`, `cover=true`, `type=none`).
  - Added `RUSTOS_DVM_GPU_POOL_MODE=sim` support in `tools/xtask/src/kvm/{guest,smoke_args,options}.rs` so fuzz boots exercise `pool=sim` without `virtgpuprobe`.
- **Bugs found & fixed (Waves 1–3):**
  1. **20 ms stall on almost every SPSC `DRM_IOCTL` (`round16`):** `try_drm_ioctl_ctx_ring()` spun ~1.5 µs then called `sleep_slice(20 ms)` without arming `FENCE_WAITERS`. Fixed in `kernel/io-manager/src/io/dvm_gpu_rpc.rs` (`wait_ctx_ring_slice()` calls `FENCE_WAITERS.arm(tid)`, added lock-free `header_flags_lockfree`/`dvm_ready_lockfree`, `PENDING_POOL_RELEASE_COUNT`/`has_pending_pool_releases`, and `DEAD_CONTEXT_COUNT` in `virtgpu_render/state.rs`) + `kernel/compat/src/user/sysops/amdgpu_render.rs` (adaptive `RPC_POLL` spin `16..=180 µs`, async `ctx_ring_slot` reclaim via `queue_dead_context_with_ring`).
  2. **`ctx_ring_base` / `ctx_ring_slot` detach/worker/dispatcher race (`rustos-dvm-gpu-rpc.c`):** Added `ctx_ring_post_completion()` and serialized `op_ctx_ring_attach`/`op_ctx_ring_detach` under `context_lock -> cmp_lock` (rejecting duplicate slot attaches with `-EBUSY`).
  3. **Dispatcher head-of-line blocking & `BO_SHARE` 1 MiB `memset` (`rustos-dvm-gpu-rpc.c`):** Narrowed `classify_job()` `is_wait` to `WAIT_CS`/`SYNCOBJ_WAIT`, offloaded heavy ops (`GEM_CREATE`/`GEM_CLOSE`/`SIM_FILL`/`SIM_VERIFY`/`SIM_INFO`) and queued non-wait same-context ops to the 8-worker pool (16 ops/ctx/pass cap, strict per-context FIFO), locked `context->serial` for non-wait worker ops, and bounded `pool_bo_share()` extent capacity to `meta.bytes / PAGE`.
  4. **Completion stash overflow drop (`ctx_ring.rs`, `amdgpu_render.rs`):** Added `CtxRing::drain_completions_while()` so a full `replies` stash leaves unconsumed records in the ring instead of advancing `cmp_consumer` and dropping a live waiter's reply.
  5. **Wave 3 hot-path cleanup (`rustos-dvm-gpu-rpc.c`, `dvm_gpu_rpc.rs`, `api.rs`, `amdgpu_render.rs`):** Piggybacked `OP_CTX_RING_ATTACH` onto `OP_CONTEXT_CREATE` (`args[1] = slot + 1`, cutting native `open()` control-ring RPCs from 2 to 1 with automatic fallback), replaced `Inner::free_ctx_rings` with lock-free `FREE_CTX_RINGS: AtomicU64`, and throttled `monotonic_nanos()` in the `try_drm_ioctl_ctx_ring()` spin loop to once per 8 iterations.
  6. **Diagnostics & `P4` `-EXDEV` root cause fixed (`rustos_dvm_gpu_share.c`, `gpupool_probe.c`, `gpu_pool_probe.rs`):** Added `live_shares`/`live_pages`/`n<node>_managed`/`free`/`low`/`high`/`file` to the `-EXDEV` refusal log (rebuilt in both `out-sim` and `out`). Reproducing `P4` (`task-3479`, `task-3520`) proved `p4_child`'s 64 MiB was **already completely freed** (`live_shares=49..51`, `live_pages=50176..52224`); the real cause was node 1 exposing only `n1_managed=58,247` pages (`227.5 MiB` of `256 MiB`) while Linux held `file=2,531` pages (`9.9 MiB`) and watermark boost lifted `low` from `275 -> 787` pages, leaving `~204 MiB` usable against `P4`'s `224 MiB` request. Updated `phase_p4()` to run `p4_child` twice (`2 × 64 MiB = 128 MiB` cumulative) followed by a `(pool / 8) * 5` (`160 MiB`, 40 BOs) sweep (leak strictly fails: `128 + 160 = 288 > 256`), synced `gpu_pool_probe.rs` validator and fixture.
- **Verified (`round16` → `round21` + 5× `P1..P8`):**
  - `round21` (`pool=sim` pool-pressure config `build/syzkaller/round21-amdgpu-pool-pressure.cfg`, 120 s, 16 procs): `RC=0`, `34–37/s` (4,545 execs), cov `4,598`, `contexts_closed=5,566`, **`total_resources=940` (`nonzero_ctx=901`, `max_res_per_ctx=3`)**, `0` panics / `0` `share_refused` / `0` `refusing buffer`.
  - `P1..P8` 5-run stability verify (`out-sim`, `cargo xtask build` + `kvm-smoke --gpu-pool-probe`): **5/5 `RC=0`**, `GPUPOOL_PROBE done phases=8 ok=8 failures=0`, `P4 child_bytes=67108864 reused_bytes=167772160 bos=40 fallbacks=0`, `refusing=0` on all 5 runs.
  - `round16` (baseline `pool=sim`): `RC=0`, `22/s` (4,223 execs), cov `4,723`, `contexts_closed=8,136`, `total_resources=180`, `dvm_gpu_rpc::Inner::spin_lean=83,453`, `SleepWaiterTable::spin_lean=73,966`.
  - `round17` (Wave 1): `RC=0`, **`35–38/s`** (6,709 execs), cov `4,857`, `contexts_closed=9,128`, `total_resources=130`, `dvm_gpu_rpc::Inner::spin_lean` dropped out of Top 20 (`< 10,826`), `SleepWaiterTable=43,891`.
  - `round18` (Wave 2 + tuned `dev_rustos_amdgpu.txt`): `RC=0`, `28–30/s` (5,509 execs), **cov `5,229`**, `contexts_closed=11,116`, `total_resources=387`, `perffuzz-slow` p50 `9,483 µs` / max `57,660 µs` (down from `115,933 µs`), `dvm_gpu_rpc::Inner::spin_lean=20,341`, `monotonic_nanos=20,152`.
  - `round19` (Wave 3): `RC=0`, `29–33/s` (5,631 execs), cov `4,867`, `contexts_closed=8,617`, **`total_resources=490`**, **0 GPU-path functions in Top 20** (both `dvm_gpu_rpc::Inner::spin_lean` and `monotonic_nanos` `< 5,746`), **0 panics / 0 `completion ring unusable` / 0 `rejected malformed` / 0 `REVOKED` / 0 `share_refused` / 0-byte DVM VMM stderr**.
  - `round20` (`virtio-gpu` default `pool=virtio`, 120 s, `round14-gpu-perffuzz.cfg`): `RC=0`, `terminal_ms=394`, `39–44/s` (5,075 execs), cov `5,728`, `0` panics/errors.
  - Unit tests: `driver-domain-protocol` (67/67), `kernel-ps -- pool_lease` (12/12), `kernel-io-manager -- dvm_gpu_rpc`, `kernel-compat -- amdgpu_render` (5/5), `kernel-compat -- virtgpu_render` (29/29), `xtask -- gpu_pool_probe` (16/16), `git diff --check` clean.
  - DVM builds: `out-sim` (51 signed modules) and `out` (50 signed modules), `-Wall -Wextra -Werror`.
  - Signed default (non-fuzz) image (`cargo xtask build`): KVM `--gpu-pool-probe` (`out-sim`, `RC=0`, 5/5 clean passes, `GPUPOOL_PROBE done phases=8 ok=8 failures=0`, `P4 reused_bytes=167772160 bos=40 fallbacks=0`, `P8 cache=wc cs_seq=1 working=1 syncobj=ok`) and KVM `--mesa-virgl-probe` (`RC=0`, `terminal_ms=230`, virgl capsets `0x6`).
- **Display UIO premature 1 ms rescan fix (`rustos-dvm-display.c`):** Live 16-vCPU `kvm-run` (`6,359` frames, `irqs=6,359` 1:1) showed `rescan_hits=785` (12.3%) and `empty_wakes=801` caused by `DISPLAY_UIO_ACTIVE_RESCAN_MS=1` timing out between RustOS's `invitation` store and delayed cross-VM IRQ delivery under `940%` host CPU load (also confirmed `repair_pixels=4,292,320` dropped to `22,050` px / `557 µs` once the full-window WebGL canvas closed). Raised `DISPLAY_UIO_ACTIVE_RESCAN_MS` from `1 -> 8 ms` (`out` + `out-sim` rebuilt). Verified `--min-ui-fps 50`: `RC=0`, `frames=186 wakes=188 empty_wakes=2 irqs=189 rescan_hits=0`, **`66.7 FPS` locked**, `pageflip_latency_us_avg=759–863 µs`, `max=2.7–3.4 ms`, `atomic_commit_us_avg=100–119 µs`.
- **Open / unverified:**
  - In that live `kvm-run`, `context 6` (`execbuffers=10,756 resources=2,223`) closed from RustOS side after `slow-frame seq=6155` (`in_fence_wait_us=38.7 ms`) with DVM clean (`0` errors, `0`-byte stderrs), and `rustos-debugcon.log` held only the 16 boot lines (`kernel-ibt`), so the WebGL crash reason inside RustOS/browser remains unisolated until reproduced with debugcon logging enabled.
  - `formal/verify-all.sh --profile pr` remains unsealed; physical `amdgpu`/NVIDIA `vfio-pci` paths remain untouched per A1–A4. Note that when bringing up a real GPU pool on Linux NUMA node 1, budget against `zone_managed_pages` (not raw SRAT span) and isolate node 1 from general pagecache.

## GPU Passthrough (`pool_mode` / `amdgpu_render`) Phase 1+2, `USWC`, Per-Context SPSC Rings & RTX 5060 Design — 2026-12-27 (unsealed, no commit)

- **User decisions honored (A1–A4):**
  - **A1:** Added separate host dGPU design doc [chrome-gpu-nvidia-tunnel-design.md](chrome-gpu-nvidia-tunnel-design.md) for NVIDIA RTX 5060 Max-Q (`0000:01:00.0`, `10de:2d59`, `GB206M`, `renderD129`, IOMMU group 14).
  - **A2:** Zero host GPU binding (`vfio-pci`) modifications; verified exclusively on virtual lanes.
  - **A3:** Implemented Phase 2 per-context lock-free SPSC submit/completion rings + batching inside `RSDVMGR1` free tail (`0x0310_0000..0x0390_0000`, 64 × 128 KiB slots, 256 × 128 B records, inline payload `<= 88 B / 96 B`).
  - **A4:** Implemented `USWC` (`DVM_GPU_POOL_CACHE_WC`) end-to-end with strict single memory-type enforcement per physical page.
- **Implemented:**
  - Wire ABI: `libs/driver-domain-protocol/src/{gpu_pool,gpu_rpc}.rs`, `driver-domains/linux/package/rustos-dvm-display/src/rustos-dvm-gpu-pool-abi.h`, `rustos_dvm_gpu_rpc_uio.c` (`FLAG_CTX_RINGS`, `OP_CTX_RING_ATTACH/DETACH`, `amdgpu` + `syncobj` request codes pinned against Linux `uapi/drm/{amdgpu_,}drm.h`, `SIM_NR_CACHE_INFO`, `RUSTOS_GPU_SHARE_FLAG_WC`). Fixed `struct rustos_amdgpu_gem_va` to full 64-byte Linux UAPI layout and refused non-zero `num_syncobj_handles`/`input_fence_syncobj_handles` on both sides.
  - `USWC` & lease custody: `kernel/ps/src/user/pool_lease.rs` (tracks `cache` per lease, returns `CacheMismatch` on unknown attribute), `kernel/compat/src/user/sysops/{render_node,amdgpu_render,virtgpu_render/state,virtgpu_render/shadow_exec}.rs`, `kernel/compat/src/user/syscall/linux/mm_broker_ops.rs` (dispatches `map_existing_user_pages_at_write_combine` for WC leases), `rustos_dvm_gpu_share.c` (checks live-extent overlap to reject conflicting WB/WC aliases with `-EBUSY`).
  - Transport & concurrency: `kernel/io-manager/src/io/dvm_gpu_rpc/{ctx_ring.rs}` + `dvm_gpu_rpc.rs` + `api.rs` (lock-free `DOORBELL_REGS`/`APERTURE_BASE`, `CtxRing::submit_inline_batch`, Dekker `doorbell_suppressed`, `attach_ctx_ring`/`detach_ctx_ring`, registered in `formal/contracts.toml` + regenerated `docs/ai/formal-contracts.generated.md`). Removed coarse `RenderFile::busy: AtomicBool` in `amdgpu_render.rs`, added `BO_SHARE` extent scratch-buffer reuse on both RustOS and DVM, enabled `pool_mode` non-blocking inline fast path in `rustos-dvm-gpu-rpc.c`, dispatched blocking `WAIT_CS`/`SYNCOBJ_WAIT` off the SPSC dispatcher thread onto workers, and updated `rustos_gpu_pool_sim.c` (`DRIVER_SYNCOBJ`, `USWC`, `CTX`, `VA`, `CS`, `WAIT_CS`, `INFO`, `CACHE_INFO`).
  - **Bug found & fixed during live KVM:** `amdgpu_render::try_drm_ioctl_ctx_ring()` originally called `matches!(self.take_reply_from_ctx_ring(ticket), Ok(Some(_)) | Err(_))` inside `sleep_slice`'s closure, draining and discarding a matching completion arriving after the 64-spin window and hanging forever. Fixed via `Cell`-captured wakeup result + `is_active()` check + 30 s deadline (`crate::arch::rtc::monotonic_nanos()`).
  - Updated `apps/gpupoolprobe/gpupool_probe.c` & `tools/xtask/src/kvm/gpu_pool_probe.rs` with Phase `P8` (`USWC` round trip + `CACHE_INFO`, `CTX/VA/CS/WAIT_CS/INFO`, pointer/MMR refusal, Linux DRM core `SYNCOBJ_*` with `WAIT_FOR_SUBMIT`).
- **Verified:**
  - Unit tests: `driver-domain-protocol` (67/67), `kernel-ps -- pool_lease` (12/12), `kernel-io-manager -- dvm_gpu_rpc` (21/21), `kernel-compat -- amdgpu_render` (5/5), `kernel-compat -- virtgpu_render` (29/29), `xtask -- gpu_pool_probe` (16/16), `git diff --check` clean.
  - DVM builds: `make -C driver-domains/linux rebuild-display` (`out`, 50 signed modules), `RUSTOS_DVM_GPU_POOL_SIM=1 make -C driver-domains/linux OUT=$PWD/driver-domains/linux/out-sim rebuild-display` (`out-sim`, 51 signed modules), `cargo xtask verify-dvm`.
  - KVM `--mesa-virgl-probe`: `RC=0` (`terminal_ms=411`, virgl capsets `0x6`, zero regression).
  - KVM `RUSTOS_DVM_OUT=.../out-sim cargo xtask kvm-smoke --no-build --gpu-pool-probe --timeout 180`: `RC=0` (`terminal_ms=271`, `GPUPOOL_PROBE done phases=8 ok=8 failures=0`: `P1 sizes=5 bytes=68280320 rounds=128`, `P2 bos=18 pages=4104 in_pool=4104 fallbacks=0`, `P3 mapping=intact`, `P4 child_bytes=67108864 reused_bytes=234881024 bos=56 fallbacks=0`, `P5 child=SIGSEGV`, `P6 revoke=SIGSEGV restart_errno=0 fresh_bos=48`, `P7 modes=4 errnos=5/5/5/5`, `P8 cache=wc cs_seq=1 working=1 syncobj=ok`).
- **Disconnected / open / unverified:**
  - `AMDGPU_CS` chunk-list marshaling (`num_chunks > 0`), `AMDGPU_GEM_VA` input syncobj arrays, and `SYNCOBJ_{HANDLE_TO_FD,FD_TO_HANDLE}` (`sync_file` fd bridging) remain explicitly refused (`EINVAL`/`EOPNOTSUPP`) pending real `amdgpu` trace (A-1 gate) and physical pass-through.
  - **Observed once (transient, worth watching):** run `task-3133` hit `-EXDEV` in `P4` (`216 MiB` of `256 MiB` pool on node 1, `63/517/682` pages outside for ~10 s), whereas `task-3126` and `task-3168` both passed `P4` cleanly at `224 MiB` with `fallbacks=0`. Likely transient Linux node-1 watermark/reclaim timing right after `p4_child` exit before `BO_UNSHARE` drained on the global ring.
  - `tools/xtask/src/kvm/options.rs` summary text still prints `"P1..P7"` (validator checks all 8 phases).
  - `formal/verify-all.sh --profile pr` remains unsealed; physical `amdgpu` A0p and NVIDIA RTX 5060 N0–N4 remain unrun (no `vfio-pci` changes).

## Upstream-Aligned GPU Pipeline Redesign (`ASYNC_FENCE_CB`, Inline RPC, EGL Priority) — 2026-12-27 (unsealed, no commit)

- **Implemented:**
  - `tools/cloud-hypervisor/v55.0-rustos.patch`: added `VIRGL_RENDERER_ASYNC_FENCE_CB` (`1 << 8`) to `virgl_renderer_init` (`FenceShared` is already `Mutex<Vec<CompletedFence>>` + `EventFd::write(1)`), rebuilt `build/artifacts/cloud-hypervisor/55.0/cloud-hypervisor` cleanly via `bash tools/build-cloud-hypervisor.sh`.
  - `driver-domains/linux/package/rustos-dvm-display/src/rustos-dvm-gpu-rpc.c`: added single-owner inline fast path (`active_jobs[INLINE_SLOT]`, `inline_can_run_op`, `try_execute_inline`) so non-blocking single-context ops (`OP_EXECBUFFER`, `OP_GETPARAM`, `OP_RESOURCE_DESTROY`, `OP_CONTEXT_CREATE`, `OP_PRIME_EXPORT/IMPORT`, and `OP_RESOURCE_CREATE` when `!pool_virtio`) run directly on `main()` without bouncing through `worker 0` (preserving strict per-context FIFO and publishing `OFF_REQ_CONSUMER` immediately after inline completion).
  - `driver-domains/linux/package/rustos-dvm-display/src/rustos-dvm-gpu-runtime.c`: request `EGL_IMG_context_priority` (`EGL_CONTEXT_PRIORITY_HIGH_IMG`) for the compositor context when exposed, falling back cleanly to default EGL 3.0 and logging the granted priority (host `virgl` Mesa does not advertise the extension today, so fallback executed cleanly).
- **Verified:**
  - Rebuilt both CH (`tools/build-cloud-hypervisor.sh`) and DVM display (`make -C driver-domains/linux rebuild-display`, `-Wall -Wextra -Werror`).
  - `realbench-5` (`8 vCPU`, `PASS 18/18`): `async_pipeline` **`1,830.2 FPS`** (Linux `1,749.1`, **1.05×**), `submit_p50=97 µs`, `frame_p50=529 µs`, **`frame_p95=594 µs`**, **`frame_p99=639 µs`** (43% lower than Linux `1,116 µs`), `max=1,259 µs`, `over_16ms=0`; `virtgpu-profile:` Window 1 `rpc` avg **`43.0 µs/call`**, Window 2 `rpc` avg **`56.1 µs/call`**, `fence` `108.5 ms`; `matrix` `clear 64/512/1024` `132/131/156 µs`, `upload 1024` `call_p50=202 µs`, `done_p50=597 µs`.
  - `--app-dmabuf-probe --app-dmabuf-virtio-gpu`: `RC=0`, `terminal_ms=162` (`virtio-gpu/virgl direct DMA-BUF zero-copy + native sync_file fence`).
  - `--min-ui-fps 50` (2880×1800, 3 `wayclick` windows): `RC=0`, `sample_sequence=3` **`66.7 FPS` locked**, `pageflip_latency_us_avg=668 µs` (`max=2,371 µs`), `gpu_render_us_avg=794 µs` (`max=2,498 µs`); `wayclick` `64.1–91.6 FPS`.
  - Updated [os-vs-linux-2026-12-27.md](performance/os-vs-linux-2026-12-27.md) §3-1.
- **Fixed UIO double-IRQ bug (`kernel/io-manager/src/io/dvm_display/peer.rs`):**
  - Instrumented `submit`/`redoorbell`/`gui` doorbell counters and proved `submit=256 redoorbell=0 gui=258`: `drain_dvm_control()` had previously moved only its debugcon log inside `if !already_confirmed`, leaving `signal_gui_dvm(expected)` echoing a spurious doorbell back to the DVM on every single frame completion IRQ.
  - Moved `signal_gui_dvm(expected)` inside `if !already_confirmed` (verified `GUI_DVM_LOGGED_INVITATION` resets at all 4 reset/revoke/offline/install sites) and removed the temporary counters.
  - Verified (`cargo test -p kernel-io-manager -- display` 22/22, `--min-ui-fps 50` `RC=0`, `--app-dmabuf-probe --app-dmabuf-virtio-gpu` `RC=0`): `frames=197 irqs=200 wakes=200 empty_wakes=13 rescan_hits=10` (exact 1:1 submit IRQ ratio + 3 boot IRQs; down from `frames=187 irqs=369 empty_wakes=200 rescan_hits=19`), `wayclick` **`87.8–94.6 FPS`** (`max_callback_gap_ms=15–17`, `terminal_ms=197`), `stats` `66.6–66.7 FPS`, `pageflip_latency_us_avg=718–903 µs` (`max=2.3–4.3 ms`).
- **Still open:**
  - True compositor-vs-app GPU queue preemption requires moving off the single shared `virglrenderer` context (e.g. `VIRGL_RENDERER_RENDER_SERVER` multi-process isolation or native GPU pass-through/GPU Pool).
  - Deeper `EXECBUFFER`/`SYNC_IOC` fuzz seeds, `SharedGpuFence` Loom/Shuttle proof, `reap_dead_contexts()` `fence_release_context`, `diskbench errno=11`, and unsealed `formal/verify-all.sh --profile pr`.

## Display Stutter Fixes & GPU Syz-PerfFuzz (`round14`) — 2026-12-27 (unsealed, no commit)

- **Live 16-vCPU `kvm-run` stutter diagnosis (`build/kvm/linux-dvm-serial.log`):**
  - App launch/heavy bursts caused `45–82 ms` compositor stalls (`slow-frame-phases`: `in_fence_wait_us=45,127 / 47,887 / 82,123 µs`), `5–12 s` freezes (`sample 25..29`: `0.2–3.9 FPS`), steady `12–24 ms` spikes (`repair_pixels=4,292,320`), `rescan_hits=352 / 6,928` frames (`5.1%`, all `slot=0`, 4 ms waits), 16-vCPU host contention (`912%` CPU on 16-thread host), and `53` `virgl_fence_set_fd: failed err=-9` warnings (pre-existing host `libvirglrenderer` `USE_EGL | THREAD_SYNC` `EBADF` warning; CH fallback completes fences).
- **Implemented:**
  - `driver-domains/linux/package/rustos-dvm-display/src/rustos-dvm-display.c`: lowered `DISPLAY_UIO_ACTIVE_RESCAN_MS` (`4 → 1 ms`), added `has_unqueued_gpu_submission(shared, queued_sequence)` pre-`poll` check, rate-limited `rescan found pending submission` serial logging (first 4 + every 32nd), and added `empty_wakes`/`irqs` counters to `relay-diag`.
  - `driver-domains/linux/package/rustos-dvm-display/src/rustos-dvm-gpu-rpc.c`: reduced spin windows (`idle_poll_ns 500 → 150 µs`, `worker 0` / `fence_thread` `250 → 100 µs`). Rebuilt via `make -C driver-domains/linux rebuild-display`.
  - `kernel/io-manager/src/io/dvm_gpu_rpc.rs`: reduced `RPC_POLL_MAX_NANOS` (`350 → 180 µs`) and `FENCE_POLL_MAX_NANOS` (`450 → 240 µs`).
  - `kernel/compat/src/user/sysops/virtgpu_render/shadow_exec.rs`: lowered `MAX_IN_FLIGHT_EXECS` (`8 → 3`) so triple-buffering overlaps cleanly without letting one app context flood 8 execbuffers ahead of the compositor.
  - Added GPU+`sync_file` fuzz config `build/syzkaller/round14-gpu-perffuzz.cfg` (includes `SYNC_IOC_FILE_INFO`, `SYNC_IOC_MERGE`, `poll`/`epoll`, `SCM_RIGHTS`).
- **Verified:**
  - `realbench-4` (`8 vCPU`, `PASS 18/18`): `async_pipeline` **`1,753.2 FPS`** (Linux `1,749.1`), `submit_p50=109 µs`, `frame_p50=528 µs`, **`frame_p99=767 µs`** (down from `1,069 µs`, Linux `1,116 µs`), `over_16ms=0`; sync `exec rpc` avg `75–102 µs/call`.
  - `--app-dmabuf-probe --app-dmabuf-virtio-gpu`: `RC=0` (`virtio-gpu/virgl direct DMA-BUF zero-copy + native sync_file fence`).
  - `--min-ui-fps 50` (2880×1800, 4 `wayclick` windows): `RC=0`, `77.5–97.6 FPS`, `stats 66.6–66.8 FPS`, `pageflip_latency_us_avg=798–940 µs`, `max=4.4–5.4 ms`.
  - `round14-gpu-perffuzz` (`RUSTOS_PROFILE=fuzz`, `8 vCPU`, `procs=16`, 180 s): `ROUND14_GPU_RC=0`, `terminal_ms=373`, `exec=5,291`, `cov=6,094`, `corpus=151`, **`0` panics / `0` `completion ring unusable` / `0` `fence failed` / `0` `rejected malformed`**, `virgl_fence_err=1`; top hot PCs were heap canary/KCOV/expected 16-on-8 contention (`DomainBudgetRuntime`, `SleepWaiterTable`, `ProcessTable`, `tlb_shootdown`).
- **Open / unverified:**
  - **New finding:** `relay-diag` shows `irqs ≈ 2 × frames` and `empty_wakes ≈ frames` even on `wayclick` (`frames=186 wakes=366 empty_wakes=193 irqs=369 rescan_hits=11`) and `round14` (`frames=5 empty_wakes=5 irqs=12`); root cause of the second UIO MSI-X IRQ per frame is not yet isolated.
  - `round14-gpu-perffuzz` opened 3,195 GPU contexts (`execbuffers=0` on fuzzed contexts; only boot `virtgpuprobe` ran `execbuffers=2`), so deeper `EXECBUFFER`/`SYNC_IOC` fuzzing needs seed programs.
  - Re-test interactive 16-vCPU (vs 8-vCPU) heavy browser/tetr.io playback manually.
  - `SharedGpuFence` Loom/Shuttle proof, `reap_dead_contexts()` `fence_release_context`, `diskbench errno=11`, and unsealed `formal/verify-all.sh --profile pr` remain open.

## GPU RPC Latency & Async Pending `sync_file` Pipeline Optimization — 2026-12-27 (unsealed, no commit)

- **Benchmark & root cause (`apps/virtgpuprobe/virtgpu_probe.c` `mesa_real_gpu_bench`, raw logs `build/gpu-matrix/{linux,rustos}-realbench-{1,2,3}.log`):**
  - Pure GPU execution (`alu`, `fillrate`, `drawcalls`) was already at native Radeon 780M `radeonsi` parity; the real-app gap came from two bottlenecks:
    1. Cold DVM GPU RPC thread wake / polling cutoffs (`EXECBUFFER` RPC `81–105 µs/call`, `wait` `179–213 µs/call`).
    2. `virtgpu_render/shadow_exec.rs` synchronously blocked on `wait_exec_fence()` whenever `VIRTGPU_EXECBUF_FENCE_FD_OUT` was set, defeating triple-buffered `EGL_KHR_fence_sync` (`async_pipeline` stuck at `1,100.3 FPS`, `submit_p50_us=902`).
- **Implemented:**
  - `driver-domains/linux/package/rustos-dvm-display/src/rustos-dvm-gpu-rpc.c`: raised `idle_poll_ns` (`50 → 500 µs`), added bounded `250 µs` spin on `worker 0` checking `job_count_hint` before `pthread_cond_wait`, pinned `fence_thread` to CPU 3 (off `worker 0` on CPU 2), and added bounded `250 µs` `poll(..., 0)` spin while active fences exist. Rebuilt cleanly via `make -C driver-domains/linux rebuild-display`.
  - `kernel/io-manager/src/{io/dvm_gpu_rpc.rs,api.rs}`: tuned `POLL_PAUSE_ITERS` (`64 → 16`), `RPC_POLL_MAX_NANOS` (`180 → 350 µs`), `FENCE_POLL_MAX_NANOS` (`240 → 450 µs`), and added non-retiring `fence_peek_for_generation`/`fence_wait_peek_for_generation` plus `fence_irq_epoch`/`FenceWaitGuard`/`arm_fence_waiter`.
  - `kernel/ps/src/{user/sync_file.rs,api.rs}` & `kernel/compat/src/user/syscall/linux/{linux.rs,service_ops/sync_file.rs,service_ops/poll_epoll/{poll_scan,epoll_wait}.rs}`: added `FenceState`/`FenceSource`, `SyncFileHandle::pending`, `ACTIVE_DYNAMIC_SYNC_FILES` O(1) bypass, pending `SYNC_IOC_FILE_INFO`/`SYNC_IOC_MERGE`, `wait_virtgpu_sync_file`, and `gpu_fence_waiter` IRQ arm/recheck (including `epoll_wait` `signal_epoch` shortcut + 250 µs fallback if waiter table saturates).
  - `kernel/compat/src/user/sysops/virtgpu_render/{state,rpc,shadow_exec}.rs`: added `SharedGpuFence` (single-latch, single-retire via `compare_exchange`, releases on `Drop` if unlatched), updated `PendingExec` to hold `Arc<SharedGpuFence>`, accepted pending sync_files on `FENCE_FD_IN`, and changed `must_sync = !staged.is_empty()` so `VIRTGPU_EXECBUF_FENCE_FD_OUT` returns immediately with a pending `sync_file`.
- **Verified:**
  - Unit tests: `kernel-io-manager -- dvm_gpu_rpc` (18/18), `kernel-ps -- sync_file`, `kernel-compat -- sync_file` & `virtgpu_render` (29/29).
  - `realbench-3` (`8 vCPU`, `PASS 18/18`): `async_pipeline` **`1,100.3 → 1,802.8 FPS`** (Linux `1,749.1`, **1.03×**), `submit_p50` `902 → 113 µs`, `frame_p50` `910 → 524 µs` (`p99=1,069 / max=1,206 µs`, `over_16ms=0`); `virtgpu-profile:` Window 2 `exec` `748 ms (480 µs/call) → 109 ms (62 µs/call)`, `rpc` `105 → 56 µs/call`, `fence` `705 → 119 ms`.
  - `--app-dmabuf-probe --app-dmabuf-virtio-gpu`: `RC=0` (`virtio-gpu/virgl direct DMA-BUF zero-copy + native sync_file fence`).
  - `--min-ui-fps 50` (2880×1800, 3 `wayclick` windows): `RC=0`, **`89.5–94.6 FPS`** (up from `66.7 FPS`, `max_callback_gap_ms=15–20`, `terminal_ms=199`).
  - Updated [os-vs-linux-2026-12-27.md](performance/os-vs-linux-2026-12-27.md) §3-1.
- **Unverified / open:** single-sample `realbench` runs; `SharedGpuFence` has no Loom/Shuttle proof yet; `reap_dead_contexts()` still calls `fence_release_context(dead.context)` (any exported `sync_file` outliving its closed `RenderFile` observes `Failed(EIO)` rather than waiting); `diskbench errno=11` and unsealed `formal/verify-all.sh --profile pr` remain open.

## Syz-PerfFuzz Continuous Optimization (Waves 1–5) & VFS IPC Small Replies — 2026-12-27 (unsealed, no commit)

- **Syz-PerfFuzz harness (`build/syzkaller/executor/executor.cc`, `build/syzkaller/round10-perffuzz.cfg`):**
  - Opt-in via `RUSTOS_PERFFUZZ=1` or `/partitions/C/apps/syzexec/perffuzz.on` (`syz-executor` 5,080,336 B installed into `build/syzkaller/rustos-syz.img` `C:/apps/syzexec/`).
  - Fixed background cleanup bug: replaced self-matching `pkill -f` (which canceled wrapper tasks before completion notice) with strict PID-based `trap 'kill "$SYZ_PID"; wait "$SYZ_PID"' EXIT`.
- **Compatibility bug fixed (`round10-boot1` `shared=0`):**
  - `kernel/compat/src/user/syscall/linux/{mm_direct_ops.rs,mm_broker_ops.rs,mm_broker_ops/mapping_ops.rs}`: implemented `MmapPlan::AnonShared` (`MAP_SHARED | MAP_ANONYMOUS` backed by an anonymous `MemfdHandle`). Verified live (`shared=1 errno=0`).
- **Wave 1 (`round10-boot2` -> `round10-boot3`):**
  1. `kernel/ps/src/user/handles/table.rs`: `may_have_display_surface: bool` O(1) bypass on `surface_overlap_segments`/`clear_covered_surface_mappings`/`display_surface_count`.
  2. `kernel/ps/src/multitask/process_table/jobs.rs`: single-pass `live_member_counts` in `job_info()` with direct-member short-circuit.
  3. `kernel/hal/src/arch/tlb_shootdown.rs`: exponential `spin_loop()` backoff (`1..=64`) in `acquire_space()` and skip `without_interrupts`/`service_requests()` when IRQs enabled and `PENDING[cpu] == 0`.
  4. `kernel/ps/src/multitask/cpu_local.rs`: bounded `slot_has_remote_owner()` by `ADMITTED_CPU_BOUND`.
- **Wave 2 (`round10-boot3` -> `round11`):**
  5. `kernel/mm/src/memory/charge.rs`: `#[repr(C, align(64))]` on `Group` + `fetch_add` fast path when `limit == UNLIMITED` (and in `charge()`).
  6. `kernel/nucleus-core/src/util/lockdep/lean_acquire.rs`: bounded exponential backoff (`1..=32`) in `spin_lean()`.
  7. `kernel/ps/src/multitask/cpu_local.rs`: replaced 4-way nested `.zip()` in `slot_has_owner_in`/`scan_task_execution_owner` with plain indexed loops.
- **Wave 3 — VFS IPC 64 KB -> exact replies & compact requests (`round12`):**
  8. `libs/rustos-user-abi/src/syscall/vfs_wire.rs`: added 21 zero-payload control ops (`MKDIR`, `UNLINKAT`, `RENAMEAT2`, `SYMLINKAT`, `LINKAT`, `CHMOD`, `FCHMOD`, `CHOWN`, `FCHOWN`, `SET_ATTRS`, `FTRUNCATE`, `FALLOCATE`, `CURSOR_SETTLE`, `INOTIFY_*`, `DUP`, `FCNTL`, `CHDIR`, `MOUNT`, `UMOUNT2`) plus `VFS_IPC_OP_READ`, `VFS_IPC_OP_LIBRARY_READ`, and `VFS_IPC_OP_FILE_IDENTITY` to `vfs_exact_control_reply_len`.
  9. `services/vfsd/src/{library_read_worker.rs,main.rs}` & `services/pagerd/src/main.rs`: `LIBRARY_READ` zeroes only the 40 B header and transfers/validates exact `40 + payload_len` bytes instead of 65,536 B (40 B on error).
  10. `libs/rustos-user-abi/src/syscall/vfs_description.rs`: extended `short_shape` to compact zero-payload small VFS requests into `<= 256 B` fast inline rendezvous.
- **Wave 4 (`round11` -> `round12`):**
  11. `kernel/ps/src/multitask/{process_table.rs,process_table/jobs.rs}`: added `killing_jobs: u32` O(1) early exit in `release_dead_jobs()` and moved 4 O(1) checks ahead of `child_count`/`has_any_member_object`.
  12. `kernel/compat/src/user/syscall/linux/stream_tx.rs`: skipped `STREAM.lock()` in `has_ready_for_endpoint()` when no stream rings are bound.
- **Wave 5 (`round12` -> `round13`):**
  13. `kernel/compat/src/user/syscall/linux/file_lock_ops/{posix_lock_pids.rs,../file_lock_ops.rs}`: added `active: AtomicUsize` O(1) empty fast path to `PosixLockPids::contains()`/`remove()` (eliminated 256-slot Acquire scan on every `close(fd)`).
  14. `kernel/compat/src/user/syscall/linux/stream_tx.rs`: replaced counter with `BOUND_SLOT_MASK: AtomicU64` so `has_ready_for_endpoint()` visits only bound slots.
  15. `kernel/io-manager/src/io/dvm_gpu_rpc.rs`: added `active_fences: usize` on `Inner` so `fence_release_context()`/`retire_fence()` skip scanning 256 entries when no fences are active.
- **Verified (all 8 vCPU, `procs=16`, 180 s each, 0 panics/0 `completion ring unusable`/0-byte VMM stderr):**
  - `round10-boot1`: cov 16,992, exec 8,124 (42–79/s); `round10-boot2`: cov 15,913, exec 10,129 (53–77/s), `terminal_ms=292`.
  - `round10-boot3` (Wave 1): cov 15,787, exec 7,751 (40–71/s), `terminal_ms=292`; `HandleTable::surface_*` gone.
  - `round11` (Wave 2): cov 16,278, exec 9,264 (48–56/s), `ROUND11_RC=0`; `scan_task_execution_owner` (710→0) & `tlb_shootdown` (41→0) gone.
  - `round12` (Wave 3+4): cov 16,645, exec 10,380 (54–58/s), `terminal_ms=276`, `ROUND12_RC=0`, `perffuzz-slow` 800→690; `release_dead_jobs` (97→0) gone.
  - `round13` (Wave 5): cov 16,648, exec 9,432 (49–56/s), `terminal_ms=296`, `ROUND13_RC=0`; `has_ready_for_endpoint` (84→0), `note_fd_closed` (256→0), `fence_release_context` (256→0) all gone. Remaining top-15 are only KCOV/heap-canary/core scheduler atomics/tmpfs `BTreeMap`/full-VM CoW fork.
  - Unit tests passed: `kernel-compat -- mm_` (46/46), `file_lock` (13/13), `stream_tx` (1/1); `kernel-ps -- surface_overlap` / `jobs::tests` / `cpu_local::tests` (7/7); `kernel-hal -- tlb_shootdown` (10/10); `kernel-mm -- charge::tests` (18/18); `nucleus-core -- lockdep` (27/27); `rustos-user-abi -- vfs` (14/14); `vfsd`; `pagerd` (77/77); `kernel-io-manager -- dvm_gpu_rpc` (18/18).
- **Unverified / open:** non-KCOV release `perf-gap` re-measurement after Waves 1–5; `diskbench errno=11` from earlier refresh; `formal/verify-all.sh --profile pr` remains unsealed.

## Zero-Copy Docs/TLA+ Sync, Display Partial Damage & Full Linux Benchmark Refresh — 2026-12-27 (unsealed, no commit)

- **Fresh Linux-vs-RustOS benchmark report:** [os-vs-linux-2026-12-27.md](performance/os-vs-linux-2026-12-27.md) (raw logs in `build/verify/bench-2026-12-27/`; reusable Linux comparator moved to `build/linux-bench/{bzImage,seed.img}`).
- **Display/tetr.io stutter optimizations:** enabled `EGL_EXT_buffer_age` + `scene_delta()` (with external DMA-BUF `source_index != 0` always damaged; `repair_pixels 5,184,000 -> 9,991`, `render_us 520-660 µs`), adaptive `4 ms` active missed-doorbell rescan + `in_fence_wait_us`/`out_fence_wait_us` phase logging, and Cloud Hypervisor `SUBMIT_3D` `submit_scratch` reuse + `250/500 µs` fallback `sync_fence_timer`. Verified with `--min-ui-fps 50` (66.7 FPS locked), `--app-dmabuf-probe --app-dmabuf-virtio-gpu` (`virtio-direct`), and `round9` syzkaller (180 s, 6,374 execs, coverage 10,335, 0 crashes, 0-byte VMM stderr).
- **Fixed `tools/bench/run-perf-gap.sh`:** symlinked `build/artifacts/cloud-hypervisor` into `$out/runtime/artifacts/` so `xtask` finds the VMM when `BUILD_DIR="$out/runtime"`.
- **Open defects discovered during refresh:**
  - `diskbench: FAIL stage=read errno=11` (`EAGAIN`) occurred in `small-copy` on `rustos-1` (1-vCPU CH 55.0); needs root-cause investigation.
  - `qemu-system-x86_64` 11.1.4 + `-machine q35` produced zero serial output for both `dvm.bzImage` and `sweep1220/bzImage`; CH 55.0 completed `diskbench` Linux in 0.44 s.
- **Cleanup:** removed old `build/verify/*` scratch artifacts (~37 GiB) and unreferenced dated docs (`docs/ai/performance/os-vs-linux-2026-12-16.md`, `docs/benchmarks/{daytime-2026-12-19,gpu-virt-2026-12-20,gui-latency-2026-12-20,kvm-16vcpu-2026-12-19,netd-socket-lifecycle-2026-12-20,overnight-2026-12-19,perf-wave-2026-12-20,sweep-2026-12-20}.md`). Kept `docs/benchmarks/{README.md,ipc-baseline.txt,core-path-bundle.md,core-paths-progress.md,cow-2026-12-20.md}` (referenced/bound).

## Zero-Copy Docs/TLA+ Sync & Syzkaller `round8`/`round8b` (`dvm_gpu_rpc` Fix) — 2026-12-26 (unsealed, no commit)

- **Docs & TLA+ synced to direct-DMA-BUF-only (`DISPLAY_RELAY_SCHEMA=3`, `virtual-direct`):**
  - Updated `driver-domains/linux/MODEL.md`, `docs/ai/abi/driver-domain.md`, `docs/ai/commands.md`, `docs/ai/commercial-quality-gates.md`, `docs/ai/infra/kvm.md`, `docs/ai/performance/ui.md`, `docs/api/xtask.md`, `formal/CONFORMANCE.md`, `formal/COVERAGE.md`, `formal/REVIEW.md`, and `formal/dvm-gpu-atlas-transport/DvmGpuAtlasTransport.{tla,cfg}` (removed `StagedCopy`/`VirtualStaged`/`stagedCopied`/`StageCopy`/`StagedExecutionRequiresCopy`/`StagedNeverClaimsZeroCopy`; kept historical evidence logs untouched).
- **Bug found by `round8` syzkaller & fixed (`kernel/io-manager/src/io/dvm_gpu_rpc.rs`):**
  - `round8-boot2-dvm.log` hit `completion ring unusable (-110) op=17 ticket=300..307` (all 8 DVM workers blocked 5 s in `post_completion()`) right after `virtgpuprobe` exited (`context 1 closed execbuffers=2 resources=73`). Waiter-less fire-and-forget `BO_UNSHARE`/`PRIME_RELEASE`/`POOL_RELEASE_GENERATION` could overflow the 64-entry completion ring before any RPC waiter drained it.
  - Added `Inner::completion_headroom()` (`request_producer.saturating_sub(completion_consumer) < limit`), `Inner::release_ring_space()` reserving 16 completion slots for ordinary RPCs and `FENCE_SIGNAL`s, drained completions before enqueue in `flush_prime_releases()`/`flush_pool_releases()`, exempted `DVM_GPU_RPC_OP_BO_UNSHARE`/`DVM_GPU_RPC_OP_POOL_RELEASE_GENERATION` from `dropped_completions`, and added `pool_release_fire_and_forget_respects_completion_headroom`.
- **Verified:**
  - `cargo test -p kernel-io-manager -- dvm_gpu_rpc`: **18/18 passed**.
  - Rebuilt signed `RUSTOS_PROFILE=fuzz` (`build/profiles/fuzz/`).
  - `round8` (2×180 s, `round8-zerocopy.cfg`, 8-vCPU RustOS + 4-vCPU x2APIC DVM): `rc1=0 rc2=0`, 11,892 execs, coverage 9,001, corpus 241, 0 crashes.
  - `round8b` (1×180 s after fix, reusing `workdir-zerocopy`): `exit=0`, `terminal_ms=403`, 6,093 execs (30–38/s), coverage **9,453**, corpus 268, **0 crashes**, **0 `completion ring unusable`**, `round8b-vmm.stderr.log` **0 bytes**, `source-path=dmabuf zero-copy=1 staged-damage-copy=0`, `relay_cpu_copy_us_avg=0`.
- **Open / unverified:**
  - TLC was not re-run on the updated `DvmGpuAtlasTransport.tla` (72,592-state run in `CONFORMANCE.md` predates `StagedCopy` removal); `formal/verify-all.sh --profile pr` remains unsealed.
  - `round8-boot2` / `round8b` logged transient `rustos-dvm-net: transmit paused errno=105 flags=0x1043` (`ENOBUFS` backpressure; recovered via `POLLOUT`/`TX_RETRY_MS`).
  - `round8-boot1-vmm.stderr.log` logged pre-existing host `virgl_fence_set_fd: failed err=-9` (also seen in older `build/cow20-*` and `build/go-rem-pressure` logs); not changed.
  - `rustos-dvm-app-backing` (`--app-dmabuf-probe --app-dmabuf-virtio-gpu`) is a private cmdline worker and was not re-executed inside syzkaller (last live-verified before this `dvm_gpu_rpc.rs` change).

## Cooperative `switch_to`, `pair`/`FpuOwner` Diet, `netd_close_ring`, `NETD_MAINT_DOMAIN`, & VFS/netd Fusions — 2026-12-24 (unsealed, no commit)

- **Implemented (NO `PKU`/`OSPKE`; `smoltcp =0.13.0` left unvendored):**
  - **A-1 (`kernel/lowlevel/src/interrupts.rs`, `kernel/hal/src/{interrupt_stubs.rs,arch/ibt.rs}`, `kernel/ps/src/multitask/irq.rs`)**: replaced `SOFTWARE_TRAP` (`SAVE_CONTEXT` + `iretq`) in `software_schedule_trap`, `fast_ipc_call_schedule_trap`, and `fast_ipc_reply_schedule_trap` with cooperative callee-saved `switch_to` stubs (`COOP_SWITCH_FRAME_SETUP`, `coop_switch_resume` with `endbr64`, `COOP_SWITCH_RESUME_SHORTCUT` on all 7 kernel return paths, `COMMIT_CONTEXT_SWITCH` count == 8 preserved). Fixed eager `.then_some((...))` tuple UB in `software_schedule_interrupt_dispatch`.
  - **A-2 (`pair.rs`, `pair/control.rs`, `ipc_lane.rs`, `runqueue/execution_time.rs`, `task_table.rs`, `win32_stop.rs`, `scheduling_context{,/dispatch}.rs`, `runtime_profile.rs`)**: owner-only `generation_counter` load/store, `has_debug_regs: AtomicBool` on `Task` + `clear_debug_registers_if_active_for_cpu`, moved `bind_lane_current_paired` outside `with_pair_image` in `try_warm_call`, refreshed `pair` arch via `ipc_lane::fresh`, removed duplicate `direct_switch_admitted` checks, skipped `ready_since`/`last_cpu`/`idle` writes on warm switches and `hop == 0` `charge_cpu_time`, single-writer `settled_cpu_ns`, and added companion `scheduling-domain-budget-refused-domain` milestone logging `policy.domain`.
  - **A-3 (`kernel/hal/src/arch/simd.rs`, `runqueue/{simd_tls,simd_image}.rs`)**: `XINUSE | saved_bv` mask narrowing via `_xgetbv(1)` (skipping `xsaveopt64`/`xrstor64` when mask == 0), per-CPU `FpuOwner { slot, task_id, epoch }` lazy restore on `!register_ipc` (invalidated on `register_ipc` entry/restore and `epoch` bumps), and fixed latent Win32 `with_stopped_simd_bytes` missing `mark_fxsave_prefix_dirty()`.
  - **B-2 VFS (`libs/rustos-user-abi/src/syscall.rs`, `services/vfsd/src/{state_files,state_storage}.rs`, `kernel/compat/src/user/syscall/linux/service_ops/{vfs_path_cache,vfs_meta,ipc_helpers}.rs`)**: 16-shard × 16-set × 2-way `vfs_path_cache` (512 entries) with `CachedReply::{Errno, Inline, Heap}` + zero-alloc `KeyRef` stack-path fast lookup for clean `/partitions/...` paths; `VFS_REPLY_FLAG_DIR_EOF` + 64-slot stamp-bound `DIR_EOF_HINTS` skipping trailing `getdents64` EOF probe hops on unfiltered cached dirs.
  - **`netd 2-1` (`services/netd/src/{inet_stack,inet_tcp,inet_datagram,stream_tx,socket_info,socket_lifecycle,service_loop}.rs`)**: added `tcp_stock::start_refill()` before serving requests (fixing thread spawn under `ports` + `Shard 0`), fixed `tcp_stock` wake threshold (`TARGET - 1` → `LOW_WATER`), moved `connect()`/`setsockopt` TCP materialization and `udp_stock::take()` outside locks, added RAII `stream_tx::PreparedSlot` moving 1,028 KiB memfd mapping outside `lock_shard` on `accept()`, and removed double `directory.lookup` in `handle_bind_in`.
  - **`netd 2-2` Phase A+B (`libs/rustos-user-abi/src/netd_close_ring.rs`, `kernel/ps`, `kernel/executive/src/{tasks,boot}.rs`, `kernel/compat/src/.../{stream_tx/close_ring,netd_refs}.rs`, `services/netd/src/{close_ring,ref_replay,service_loop}.rs`)**: split `netd_refs::service()` onto dedicated `nucleus_netd_close_task` (`NETD_CLOSE` kick slot), added atomic `PENDING_CLOSES`/`CLOSE_QUEUED`/`DRAIN_PROGRESS_EPOCH` + `DRAIN_WAITERS` + `sleep_nanos_unless_with_post_arm` (removing `yield_now()`/`cond_resched()` polling and O(16K) scans), added 20 KiB sealed-memfd SPSC `netd_close_ring` drained by `netd-close-reap` with 1-roundtrip `CQ` completion retirement (`NETD_IPC_OP_REF_MAINTENANCE` kept as fallback) and `cq_head` replay retirement, and removed inline `try_pump_close_ring_nonblocking()` from foreground `netd_refs::release()` after `round2-perf-gap` caught an `+8–9 µs` preemption regression.
  - **`netd 2-3` Step 1+2 (`libs/rustos-user-abi/src/syscall{,/scheduling_context}.rs`, `kernel/ps`, `kernel/compat`, `services/rootd/src/{service_manifest,scheduling_policy}.rs`, `services/netd/src/{inet_stack,inet_datagram,close_ring,provider_accounting,service_loop}.rs`)**: demoted speculative `netd-tcp-stock`/`netd-udp-stock` via `SYS_RUSTOS_SCHED_DEMOTE_SELF`; added `NETD_MAINT_DOMAIN` (`0x1_001`, `crit 1`, `4 ms / 10 ms`) + `SYS_RUSTOS_SCHED_ENTER_MAINT_DOMAIN` (`0x5255_007b`, pre-admitted by `rootd` without overwriting `default_policy`), entered by `netd-close-reap`, `netd-session-refund`, and `netd-health`.
  - **B-2 `netd` (`libs/rustos-user-abi/src/syscall.rs`, `kernel/compat/src/.../{net_broker_ops,stream_tx/udp}.rs`, `services/netd/src/{sharding,socket_lifecycle,provider_accounting,udp_rx,inet_datagram}.rs`)**: fused `NET_BROKER_OP_PREPARE_SOCKET_CHARGED` (`0x8027`) and `NET_BROKER_OP_UDP_RX_ATTACH_AND_ROUTE` (`0x8028`), plus `is_datagram: Option<bool>` inside `SocketDirectory`'s private `DirectoryEntry`.
- **Validation (`build/verify/netd-opt/{round2,round3}-perf-gap/` vs `control-global-fsgs/` & matched Linux `bzImage`, 8 vCPU CH):**
  - Static contracts (`check-performance-contracts.sh`, `check-dispatch-source-contracts.py`, `check-kernel-policy-boundary.sh`, `python3 formal/check-rust-source-contracts.py` — 0 warnings after adding `ORDERING` comments in `netd_refs.rs`): PASS.
  - `formal/run-source-conformance.sh`: PASS (`checks=1629 models=163`).
  - Host unit tests: `kernel-hal` 125 (1 ignored), `kernel-ps` 1,405, `kernel-compat` 778, `kernel-executive` 11, `rustos-user-abi` 192, `netd` 213 (4 ignored), `vfsd` 364 (1 ignored), `rootd --features host-test` 209 — ALL 0 failed. *(Note: running `rootd` without `--features host-test` SIGSEGVs because production `rootd` is freestanding.)*
  - Signed build (`RUSTOS_AUTO_RECLAIM=0 cargo xtask build`): PASS (`stage: timing total=3.528s`).
  - 1-vCPU `kvm-smoke --no-build`: PASS (`control-smoke events=1 terminal_ms=75`, down from `140 ms`).
  - `round2-perf-gap` caught inline `try_pump_close_ring_nonblocking()` in `netd_refs::release()` regressing `tcp_close_listening` `1.12 → 10.23 µs` and exhausting `NETD_MAINT_DOMAIN` (`0x1001`) `2/3` boots; fixed before `round3-perf-gap`.
  - **`round3-perf-gap`** (all 9/9 boots `exit=0`; both `B` and `R` at matched ~2.4 GHz `tcp_getsockname 0.86/0.88`, `mprotect_ro_4K 3.00/2.98`; `L` at ~4 GHz `getpid 0.33`):
    - `IPC_SERVICE_NETD` domain refusal: **`0/3`**; `NETD_MAINT_DOMAIN` (`0x1001`) refusal: **`0/3`**; `netd` `ipc slow service`: **`0/3`** (remaining slow lines are `vfsd` `endpoint=65762`; boot-time refusal is `uiserver` `0xe`).
    - `fat_getdents_16_1024`: `13.28 → 7.49 µs` (`1.77×`, `p95 13.6 → 7.8`; `round2` tied Linux `7.05` vs `7.03`), `fat_getdents_16_16384`: `13.25 → 7.51 µs` (`1.76×`), `fat_getdents_256_16384`: `18.59 → 12.86 µs` (`1.44×`, L `87.17`), `fat_getdents_256_1024`: `84.40 → 76.00 µs` (`1.11×`, L `97.27`), `fat_negative_stat_hot`: `2.25 → 1.96 µs` (`1.15×`).
    - `tcp_socket`: `21.82 → 14.81 µs` (`1.47×`, `p95 68.8 → 21.6`, `p99 105.3 → 45.3`), `udp_socket`: `22.57 → 15.64 µs` (`1.44×`, `p95 66.8 → 29.6`, `max 5,039 → 98.3`).
    - `tcp_socket_close`: `25.32 → 17.63 µs` (`1.44×`, `p95 96.3 → 31.2`, `p99 149.9 → 43.5`), `udp_socket_close`: `21.83 → 18.16 µs` (`1.20×`, `p95 108.3 → 30.1`, `max 318.5 → 118.3`).
    - `tcp_socket_listen_close`: `42.98 → 37.05 µs` (`1.16×`, `p95 159.4 → 66.3`, `p99 209.1 → 92.2`, `max 2,691 → 436.6`), `udp_socket_bind_close`: `45.86 → 39.06 µs` (`1.17×`, `p95 202.7 → 74.7`, `max 3,124 → 322.8`).
    - `tcp_bind`/`tcp_listen`/`udp_bind` `p50` flat at ~2.4 GHz (`9.78→10.36`, `10.98→10.77`, `14.23→14.71`), `p95` improved (`49.7→26.8`, `41.3→31.8`, `75.0→64.2`).
    - `tcp_close_listening` `1.15 → 2.62 µs` / `udp_close_bound` `1.16 → 2.65 µs` / `tcp_close_unbound` `1.70 → 2.50 µs` (at 2.4 GHz; `nucleus_netd_close_task` returns to sleep faster than the old synchronous `service_cleanup_task`, so `kick_netd_close()` wakes it per standalone close).
    - `ipcbench` (~2.4 GHz `B` vs `R` medians): `ipc_rt_intra_process_reply_recv 18,880 → 17,480 cyc` (`4,728 → 4,378 ns`, `1.08×`), `call_to_recv 9,520 → 8,760`, `reply_to_return 9,200 → 8,560`, `state_fork_ipc 19,680 → 17,560` (`1.12×`), `state_exec_ipc 18,040 → 17,440` (`1.03×`).
- **Remaining / disconnected / unverified:**
  - `smoltcp =0.13.0` is an external crate (unvendored), so `listen()` still materializes 1.5 MiB rings from pre-warmed `tcp_stock` (not zero-ring lazy attach).
  - Remaining `stream_tx::try_attach` sites (`handle_inet_send_in_state`, `handle_inet_recv_with_wake`, `pop_ready_tcp_accept_in_state`) and `resize_udp_receive_buffer` still hold `lock_shard`; `rtc::sample_ticks_local()` could skip unused 128-bit `monotonic_nanos` scaling on warm pair hits; `netd` `close_ring` Dekker arm/recheck has unit tests but no Loom/Shuttle proof yet.
  - Pre-existing unrelated audits remain unchanged; `formal/verify-all.sh --profile pr` remains unsealed.

## LIFO Receiver Wakeup, `netd` Tail Root-Cause Fixes, `self.pd`/`mmio_pd` `GLOBAL`, & `CR4.FSGSBASE` — 2026-12-24 (unsealed, no commit)

- **Implemented:**
  - `kernel/ipc-runtime/src/ipc/endpoint_priority.rs`: changed `waiting_receivers` insertion to `push_front` (LIFO) so sequential calls keep hitting the warmest paired worker on the same CPU (`pending_messages` / `pending_system_messages` remain strictly FIFO). Updated the stale FIFO waiter-order assertions in `fast_call_tests.rs`, `receiver_waiter_tests.rs`, `receive_transaction_tests.rs`, and `tests.rs`.
  - `services/netd/src/{udp_rx,sharding,inet_datagram}.rs`: added RAII `PreparedSlot<'a>` + `SlotPool::prepare()` + `RxRings::try_attach_prepared()`, exposed `ShardCluster::udp_pool`, and moved `alloc_sealed_memfd_mapping()` outside `ports`/`directory`/`lock_shard` locks.
  - `kernel/ps/src/multitask/scheduler.rs`: lowered `MAX_SYNC_HANDOFF_CHAIN_TICKS` from `8` to `2` (uncontended pairs stay warm indefinitely; contended pairs yield to runnable fair competitors such as `service_cleanup` within 1–2 ticks).
  - `kernel/compat/src/user/syscall/linux/service_ops/{vfs_socket/netd_refs.rs,ipc_helpers/netd_socket_reply.rs}` & `netd_refs/tests.rs`: added bounded `throttle_socket_creation_backlog()` on `SYSCALL_OFFLOAD_OP_LINUX_SOCKET` only (high water `CLOSES_PER_TURN = 8`, max `5 ms` `yield_now()` + `kick_service_cleanup()`, guarded against disabled preemption / held spinlocks; `close`/`dup`/`fork` remain strictly non-blocking). Aligned `release_lane_clear()` from `< 2` to `< CLOSES_PER_TURN` (`8`).
  - `services/netd/src/{inet_stack,inet_datagram}.rs`: set both `tcp_stock` and `udp_stock` to `TARGET = 16`, `MAX_STOCK = 24` (matches [local-fd.md](abi/local-fd.md); reverted an intermediate `MAX_STOCK = 48` experiment after backpressure fixed the root cause).
  - `kernel/mm/src/memory/kernel_vm.rs`: added `PageTableFlags::GLOBAL` to `self.pd` (`huge_flags`, propagated to split 4 KiB leaves) and `mmio_pd` (`huge_flags`). `USER_PML4_INDEX = 1`, so `pml4[0]` is supervisor-only (`GLOBAL` lives on leaf PDEs; splitting `pdp` alone would not exclude `pml4[0]` without duplicating 2 MiB of `self.pd`), and all mutation/unmap paths run under `begin_global_mapping_mutation()` (`flush_all_including_global()`).
  - `kernel/hal/src/arch/{fsgsbase.rs,mod.rs,tlb_shootdown.rs}`, `kernel/hal/src/api.rs`, `kernel/ps/src/multitask/scheduler/return_architecture.rs`: enabled per-CPU `CR4.FSGSBASE` (gated on `CPUID.(EAX=7, ECX=0):EBX[0]`) in `admit_current_cpu_online()` and routed all 3 `FsBase::write` sites through `crate::arch::tls::write_fs_base(cpu, base)` (`wrfsbase` with `FsBase::write` fallback).
  - Removed all temporary diagnostic probes (`DIAG_TAIL`, `DT2`, `DT3`) — verified absent with `rg`.
- **Validation (`build/verify/netd-opt/{lifo,tail-fix,chain2,backpressure,global-fsgs}-perf-gap/`, 8 vCPU CH vs `build/verify/netd-opt/control/` & matched Linux `bzImage`):**
  - Static conformance checks (`check-performance-contracts.sh`, `check-dispatch-source-contracts.py`, `check-kernel-policy-boundary.sh`, `python3 formal/check-rust-source-contracts.py`) and `formal/run-source-conformance.sh` (`checks=1629 models=163`): PASS.
  - Signed build (`RUSTOS_AUTO_RECLAIM=0 cargo xtask build`): PASS (`stage: timing total=3.263s`).
  - Host unit tests (**3,141 passed, 0 failed, 5 ignored**): `kernel-compat` 775, `kernel-hal` 123 (1 ignored), `kernel-ipc-runtime` 130, `kernel-mm` 274, `kernel-ps` 1,405, `rustos-user-abi` 201, `devmgrd` 22, `netd` 211 (4 ignored).
  - 1-vCPU `kvm-smoke --no-build`: PASS (`control-smoke events=1 terminal_ms=140`, `DVM cid=1177077, inventory=8, virtio-net=missing, virtio-gpu=bound`).
  - `scheduling-domain-budget-refused` for `netd` domain `0x08` (`*0805`): `lifo` `2/3` → `tail-fix` `3/3` → `chain2` `1/3` → `backpressure` `0/3` → `global-fsgs` `0/3`; `netd` `ipc slow service`: `0/3` in `backpressure` and `global-fsgs` (remaining slow lines are `vfsd` `endpoint=65730`).
  - `backpressure-perf-gap` (all 9 boots `exit=0`, `getpid 0.53 → 0.53`, L `0.33`): `tcp_listen 23.54 → 12.05` (`1.95×`, max `2,122.5 → 115.4`), `tcp_bind 20.94 → 10.51` (`1.99×`), `udp_bind 31.01 → 14.81` (`2.09×`), `tcp_close_listening 5.47 → 1.42` (`3.84×`, L `1.66`), `udp_close_bound 2.75 → 1.12` (`2.45×`, L `1.15`), `tcp_socket_listen_close 90.18 → 50.93` (`1.77×`, max `589.7 → 267.0`), `udp_socket_bind_close 84.04 → 40.67` (`2.07×`, max `272.9 → 311.1`).
  - `global-fsgs-perf-gap` (~4 GHz turbo, `getpid 0.32 → 0.32 µs`, L `0.33 µs`; `R-1/2/3` & `L-1/2/3` `exit=0`; caveat: unmodified control boot `B-2` exited `1` with `runtime trace dependency moved backwards at storage-data-plane: no eligible repeat after 190429 us`): `tcp_bind 12.64 → 5.71` (`2.21×`), `tcp_listen 12.99 → 6.36` (`2.04×`, max `61.4`), `udp_bind 18.07 → 8.74` (`2.07×`, max `95.5`), `tcp_close_listening 2.18 → 0.66` (`3.30×`, L `1.66`), `udp_close_bound 2.06 → 0.68` (`3.03×`, L `1.15`), `tcp_socket 18.50 → 13.43` (`1.38×`, p95 `42.8 → 65.4`), `udp_socket 16.35 → 13.01` (`1.26×`, p95 `43.5 → 60.9`), `tcp_socket_close 20.52 → 14.18` (`1.45×`, p95 `41.8 → 61.4`), `udp_socket_close 23.06 → 14.61` (`1.58×`, p95 `56.2 → 90.3`, max `1,985.1 → 208.5`), `tcp_socket_listen_close 55.87 → 44.65` (`1.25×`, p95 `86.6 → 112.2`, max `243.5`), `udp_socket_bind_close 45.27 → 23.80` (`1.90×`, p95 `87.0 → 122.5`, max `2,081.9 → 176.2`), `discard_resident_4K 1.87 → 1.43` (`1.31×`), `mprotect_ro_4K 2.24 → 1.79` (`1.25×`), `mprotect_ro_1024K 3.08 → 2.62` (`1.17×`), `fat_getdents_16_1024 13.01 → 11.24` (`1.16×`), `fat_getdents_256_1024 82.95 → 72.64` (`1.14×`, L `97.00`), `fat_getdents_256_16384 18.05 → 16.27` (`1.11×`, L `87.13`), `fat_rename_lfn_256 21.31 → 20.51` (`1.04×`, L `430.79`).
  - `ipcbench` (`global-fsgs-perf-gap`, `B-1/3` vs `R-1/2/3` medians, cycles): `null_syscall_getpid 720 → 720`, `sched_yield 760 → 760`, `ipc_try_recv_empty 1240 → 1240`, `ipc_rt_intra_process 11560 → 11600`, `ipc_rt_intra_process_reply_recv 10900 → 10880`, `ipc_rt_cross_process_syscalld_getuid 880 → 880`, `mmap_split_survives_3_pages 38780 → 32480`, `fork_cow_private_write 1309540 → 1363080` (8-iter noise).
  - Trade-off: `throttle_socket_creation_backlog` adds ~18–34 µs to `socket()`/`socket_close` `p95` (one brief yield per 8 sockets) in exchange for eliminating the `67–119 ms` LIFO tail spikes (~500–850× reduction).
- **Remaining / disconnected / unverified:**
  - Remaining cross-process hop gap vs Linux: non-PCID user TLB flush on AMD Zen 4 (`CPUID.1:ECX[17] == 0`), `KernelGsBase` `WRMSR`, `xsaveopt`/`xrstor` on non-`register_ipc` callers, and `SOFTWARE_TRAP` `SAVE_CONTEXT`/`iretq`.
  - Disconnected rendezvous paths & pre-existing unrelated audit failures remain unchanged (`devmgrd` `OPEN`, `vfsd` `BULK_READ`, `pagerd`; `cost-check` 7 failures, `formal/selftest.sh` 3 SMP contracts, `rustos-ring-proof-kernel` 6 stale mirrors, `implementation-mutations.tsv` 17 mismatches, `prctl_ops.rs` `PR_{SET,GET}_TIMERSLACK`). `formal/verify-all.sh --profile pr` remains unsealed.

## Ring 3 Rendezvous Expansion, `FastCallFrame` Prepared Handles, & `CR4.PGE` — 2026-12-24 (unsealed, no commit)

- **Implemented:**
  - `kernel/ipc-runtime` (`ipc/mod.rs`, `api.rs`, `fast_call_tests.rs`): added `prepared_reply_handles` to `FastCallFrame`, `FastEndpointResponseWithHandlesTake` + `take_fast_endpoint_response_with_handles`, inline refusal (`BufferTooSmall`) when handles are attached, fast-frame binding in `bind_prepared_reply_handles_for_process` (rejecting virtual tokens cleanly), and transfer reclamation in `cancel_endpoint_call_with_transfers` / `cancel_endpoint_calls_for_task`.
  - `libs/rustos-user-abi`, `services/devmgrd`, `kernel/compat` (`ipc_ops.rs`, `ipc_ops/registers.rs`, `marshal.rs`, `service_ops/ipc_helpers.rs`, `netd_socket_reply.rs`): expanded `service_replies_on_receive_thread` to `[VFSD, LOADERD, STORAGED, INPUTD, ROOTD, UISERVER]`, added per-call `ReplyAuthority` for `NETD` prepared sockets (non-ICMP `SOCKET` and nonblocking `ACCEPT` via `call_service_endpoint_with_received_entries_until_with_authority`), `SESSIOND`, and `DEVMGRD` (shared `devmgrd_ioctl_delegates_to_worker` predicate covering the 7 delegated ioctls).
  - `kernel/hal/src/arch/tlb_shootdown.rs`, `kernel/mm/src/memory/{kernel_vm.rs,kernel_stack.rs}`: AMD Zen 4 (Ryzen 9 270) exposes `invpcid` without `PCID`, so every cross-process `write_cr3_raw` previously flushed all kernel 4 KiB TLB entries. Enabled `CR4.PGE` in `admit_current_cpu_online()` (strictly after `initialize_application_processor_cache_attributes()` checks `CR4.PGE == 0`), added `flush_all_including_global()` (`invpcid(AllContexts)` or `CR4.PGE` toggle) for `GLOBAL_SCOPE` invalidation, and marked strictly higher-half `image_pt` (immutable) and `kernel_stack` (already reclaimed under `begin_global_mapping_mutation().flush_for_reclaim()`) with `PageTableFlags::GLOBAL`. `self.pd` (direct map, shared with `pml4[0]`) and `mmio_pd` remain non-global.
  - Reverted all 7 temporary diagnostic probe files (`ipc_fast_metrics.rs`, `current/ipc.rs`, `pending_reply.rs`, `ipc_publication.rs`, `service_loop.rs`, `ipc_ops.rs`, `ipc_ops/registers.rs`).
- **Benchmarks (`build/verify/netd-opt/{ab-perf-gap,pge-perf-gap}/`, 8 vCPU Cloud Hypervisor, `powersave` ~2.39 GHz, 3 interleaved boots vs `build/verify/netd-opt/control/`):**
  - Clean rendezvous-only (`ab-perf-gap`, `getpid_control` `0.541 → 0.531 µs`, L `0.421 µs`): `udp_socket` `31.04 → 29.46 µs`, `tcp_socket` `29.50 → 30.95 µs`, `udp_bind` `30.82 → 33.79 µs`, `tcp_bind` `19.45 → 22.58 µs`, `tcp_listen` `20.14 → 21.16 µs`, `fat_rename` `17.33 → 18.11 µs`. Profiling (`probe2`–`probe7`) showed `netd` fast handoffs were 100% `CommittedSameCpu`, `reserve ~0.66 µs`, `publish ~0.18 µs`, handler bodies already fast (`bind ~1.4 µs`, `listen ~2.7 µs`, `create ~8–13 µs`), and cross-process hops paid `~8.3 µs` each way (`kernel_to_enqueue ~6.5 µs` in `diag-run`, vs `1.44–2.41 µs` intra-process `ipc_rt_intra_process_reply_recv`). Host Zen 4 `xsaveopt+xrstor` AVX-512 dirty ZMM measured `223.9 ns` @ 4 GHz (`fxsave+fxrstor` `118.8 ns`).
  - Rendezvous + `CR4.PGE`/`GLOBAL` (`pge-perf-gap`, `getpid_control` `0.541 → 0.541 µs`, L `0.331 µs`, `nucleus.elf` sha256 `054190e74f987d1be2914a4e2359a23ee943eac030efd87162c59750d419c475`): `udp_socket_bind_close` `86.30 → 68.51 µs` (`1.26×`, p99 `778.5 → 220.9`), `tcp_socket_close` `39.04 → 30.27 µs` (`1.29×`), `udp_socket` `35.20 → 28.48 µs` (`1.24×`), `tcp_listen` `22.64 → 19.18 µs` (`1.18×`, p99 `366.4 → 76.2`), `udp_bind` `32.24 → 27.91 µs` (`1.16×`), `tcp_socket` `36.97 → 33.31 µs` (`1.11×`), `tcp_socket_listen_close` `96.18 → 87.27 µs` (`1.10×`), `tcp_close_unbound` `2.73 → 1.98 µs` (`1.37×`), `fat_getdents_16_1024` `13.25 → 11.61 µs` (`1.14×`), `fat_getdents_16_16384` `13.02 → 11.63 µs` (`1.12×`), `fat_getdents_256_1024` `82.55 → 74.29 µs` (`1.11×`), `fat_rename` `17.23 → 16.18 µs` (`1.06×`), `fat_create_close_unlink` `44.33 → 42.75 µs` (`1.04×`), `mprotect_ro_4K` `3.68 → 3.13 µs` (`1.18×`), `discard_resident_4K` `3.20 → 2.64 µs` (`1.21×`). Outlier caveat under `powersave`: `mprotect_ro_16384K` `B=[29.7, 23.6, 26.1]` vs `R=[49.3, 24.2, 35.0]`, `mincore_resident_16384K` `B=[4.9, 4.1, 4.6]` vs `R=[11.1, 4.4, 8.5]`.
- **Remaining / disconnected / pre-existing audit items:**
  - Remaining cross-process hop gap vs Linux: non-global `self.pd` direct map (shared with `pml4[0]`), user TLB flush on non-PCID CPUs, `FsBase`/`KernelGsBase` `WRMSR`, `xsaveopt`/`xrstor` on non-`register_ipc` callers, and `SOFTWARE_TRAP` `SAVE_CONTEXT`/`iretq` (vs `fast_ipc_call_direct_schedule`).
  - Disconnected rendezvous paths: `devmgrd` `OPEN` (`SYS_RUSTOS_IPC_REPLY_WITH_HANDLES`), `vfsd` `BULK_READ` (`Detachable`), `pagerd` (`fault_wait` + `try_recv`). Also `netd_refs::release_lane_clear` (`self.closes.len() < 2`) still sent `216–461/1,792` `socket()` calls queued.
  - Pre-existing unrelated audit failures (not fixed here): `cargo xtask cost-check` (7 failures), `formal/selftest.sh` (3 SMP contracts in `proc_broker_ops.rs`/`exec.rs`), `rustos-ring-proof-kernel` build (6 stale `mirror` rows), `formal/implementation-mutations.tsv` (17 mismatches), `prctl_ops.rs` `PR_{SET,GET}_TIMERSLACK` returning `EINVAL`. `formal/verify-all.sh --profile pr` remains unsealed.

## Bulk IPC latency — 2026-12-23 (completed, unsealed)

- **Changes (no commit):**
  - `kernel/ipc-runtime`, `kernel/compat` (`ipc_ops.rs`, `ipc_ops/registers.rs`, `ipc_reply_recv.rs`, `inline_reply.rs`), `kernel/ps/src/user/sysops/usermem.rs`, `formal/ring-proof-kernel/src/lane_ipc2_shim.rs`: unified single-slot pooled request/reply spill (`RequestReady`/`RequestTaken`/`ResponseReady`) with exact `RequestReady` rollback custody, fused single-pass uninit request copy + full reply-range validation (`copy_from_retained_user_uninit_and_validate_write`), `UserCall::Queue` deadline preservation across fallback (no budget renewal, removed dead `IPC_FAST_CALL_LIVE`), and post-wake non-enrolling combined queue/frame take. Updated `formal/check-performance-contracts.sh` (`copy_payload_from_user`) and `apps/ipcbench/src/ipc_probes.rs` admission test witness.
  - `kernel/ps/src/multitask/scheduler/`: `runqueue_policy.rs` (`sync_wake_has_competition` ignores idle-only custody so warm callers stay on CPU), `dispatch_policy.rs`/`dispatcher.rs` (retain `retained_runtime_ns` across timer re-dispatch of `Current` instead of restarting the 20 ms burst every 4 ms), `local_dispatch.rs` (`burst_exhausted` scales retention by admitted same-class peer count down to `SCHED_MIN_GRANULARITY_NS`), and `current_return.rs`/`ipc_lane.rs`/`pair.rs`/`task_weight.rs` (charge actual elapsed vruntime >=1 on committed blocking waits/IPC hops instead of a 200 µs floor).
  - `apps/ipcbench`, `tools/xtask/src/bench*`: added paired `ipc_rt_{bytes,queued}_{32k,64k}` probes and CPU-change tail correlation (`switched_over1m`/`switched_over10m`).
- **Verified (`build/verify/ipc-tail/`, matched `control/` HEAD kernel + identical `rustos-esp.img`/`ipcbench`, `governor=powersave`, 20/20 boots passed, `failures=0`):**
  - Static & formal checks: `check-performance-contracts.sh`, `check-dispatch-source-contracts.py`, `check-rust-source-contracts.py`, `check-kernel-policy-boundary.sh`, `cargo xtask formal-contracts check` (`models=162 flows=86 transitions=1051 witnesses=1629`), and `run-source-conformance.sh` (`checks=1629 models=163`) PASS.
  - Host tests (**2,847 passed, 0 failed, 2 ignored**): `ipcbench` 27, `kernel-compat` 774, `kernel-ipc-runtime` 129, `kernel-ps` 1,405, `xtask` 512 (2 ignored). Signed build `stage: timing total=4.417s`.
  - Paired A/B (`fref` → `fopt`, µs, `paired=20000` each): `bytes_32k` 1-vCPU p50 `10.40 → 8.80` (p99 `45.51 → 38.35`, `alu` 6120→5640), 8-vCPU 0% p50 `10.79 → 9.20` (p90 `15.92 → 9.67`, p99 `36.38 → 33.15`, switches `36 → 0`), 8-vCPU 100% p50 `6.64 → 5.90` (p99 `96.42 → 42.06`, `>1M` `175 → 158`, `>10M` `24 → 17`, switches `52 → 0`); `bytes_64k` 1-vCPU p50 `15.90 → 12.99` (p99 `47.03 → 41.62`), 8-vCPU 0% p50 `16.39 → 13.34` (p90 `26.09 → 15.98`, p99 `60.95 → 37.47`, mean `19.93 → 14.69`, switches `74 → 0`); `queued_32k` 8-vCPU 0% p90 `16.75 → 10.75` (p99 `40.83 → 21.71`, p999 `251.85 → 63.22`, `>1M` `20 → 8`, switches `64 → 0`); `queued_64k` 8-vCPU 0% p90 `24.03 → 15.50` (p99 `64.99 → 54.80`, p999 `458.57 → 110.65`, worst `2,925.14 → 290.30`, `>1M` `27 → 1`, switches `62 → 0`). 8-vCPU CPU switches dropped `360 → 0` across all 6 boots. 1-vCPU `runtimed` boot `PRE`/`POST` reply timeouts improved `4/4 → 3/1` (vs `e`'s `PRE` 10 before `burst_exhausted`).
- **Remaining / unverified:**
  - Host `scaling_governor=powersave` and KVM host preemption still produce rare 1–5.6 ms outliers (confirmed via `diag5` `STEAL_TIME` and `server_body` stalls up to ~780 µs under 100% 16-worker host saturation; e.g. `fopt-queued_32k-8-100` p99 `616.37` vs `fref` `175.17` with `>10M` `13` vs `22`, `fopt-bytes_32k-8-0` worst `4,064 µs` vs `e`'s `397.6 µs`). No hard worst-case tail bound claimed.
  - `formal/verify-all.sh --profile pr` (PR seal), `formal/ring-proof-kernel/` Shuttle compile/run for the updated `lane_ipc2_shim.rs`, and pinned `performance`-governor reruns were not executed.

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
benchmarks recorded in pruned `perf-wave-2026-12-20.md`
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
  authorize queue retry. No new direct-switch authority. See the pruned
  `perf-wave-2026-12-20.md` (`#shared-publication--final-comparison`).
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
  `tlb-ack-liveness-timeout` directly to port `0xE9`. See pruned
  `perf-wave-2026-12-20.md` (`#wave-12--12b--cross-subsystem-tail-fixes-2026-12-21`).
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
- Sweep results (pruned `sweep-2026-12-20.md`): use `socket-last` and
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

- **RustOS vs Linux full bench (2026-12-16, pruned `os-vs-linux-2026-12-16.md`):** fd/path metadata syscalls were 9-16x slower and are now ~1.0-2.5x with the Ring 0 caches; `open`/`close`/`flock` remain 6-17x (one vfsd round trip, not cacheable). `exit_retire_to_reap` regressed ~2.3x vs the 2026-10-22 table (0.35M -> 0.80M cycles, cause not found). Fork/exit/exec 3-6x, pipe/socket latency 1.6-1.9x, FAT32 seq write+fsync 0.17x, UDP RR ~6-7x; `core_state` Linux guest crashes (`child-status=11`) and the xtask ratio table was refused by the 3% CPUID anchor gate, so ratios there are hand-computed from raw p50.

- **Network gaps (`docs/ai/performance/network-turn-plan.md`):**
  - **DVM TX GSO on hardware TSO:** GSO is live over `passt` with kernel software segmentation; hardware TSO over a physical/vhost-TSO-capable NIC (or an opt-in `tap` backend with `offload_tso=on`, which needs host `sudo`/`CAP_NET_ADMIN` and is not implemented) has not been measured.
  - **UDP RR latency & saturation:** loopback `udp_rr` p50 (`83-132 us` vs host `20-24 us`), physical NIC / external WAN saturation throughput, multi-flow scaling benchmarks, `MSG_WAITALL`/timeout changes after stream attach on extended stress, and suspected ET-epoll race on unfused rings under concurrent load remain to be profiled further.
- **Wait/latency structural bounds (`docs/ai/performance/wait-latency.md`):**
  - Linux `clock_gettime` ~0.48 us/call (no vDSO `AT_SYSINFO_EHDR`), Win32 64 KiB file I/O ~24 us (Ring 3 `vfsd` IPC boundary), 8v cross-CPU futex/event wake ~28-40 us, `kill(-1, sig)` `ENOSYS`, `setitimer`/`getitimer` absent, Win32 process-termination killed threads reporting tid 0.
- **KakaoTalk & Win32 UI open items:**
  - Startup disk I/O attribution after the early burst (~94k `storaged` reads) and online post-login / 2 s NT wait behavior; `x2.0` DPI text clarity on KakaoTalk main window; interactive resize/maximize with configure inset; `NtSetInformationToken`, `NtNotifyChange*`.

## Extended Fuzzing & Optimization (Batches 11–16) + PR Formal Gate Seal (2026-12-29)

- **Done & verified (uncommitted; 125 entries in `git status --short`, no commit/push authorized):**
  - **Batches 11–13:** Fixed Win32 `OP_PIPE` (`WIN32_NAMED_PIPES` + `FSCTL_PIPE_PEEK` + `PipeHandle::peek_bytes`), `OP_DIR_NOTIFY`, and `OP_WINSOCK`; `netd` `INET_CLOSING_CAPACITY` `64 -> 8` + `tcp_stock::recycle_closed_and_put` (`phys_free +501..503 MiB`); O(1) `jobs.rs` `subtree_stats`/`subtree_objects` + `for_each_occupied_object`; lock-free `ipc_ops` capability snapshot/ownership; sharded `boot-random` (16 cache-padded `ChaCha20Rng` shards); O(1) `job_info` `child_count`; `frame_cache.rs` single-shard fast-path; `net-epoll` fault rule tuning.
  - **Batch 14 (sparse `memfd::truncate`, `FenceWaiters::arm`, lock-free `dvm_gpu_rpc` metadata):** `kernel/ps/src/user/memfd.rs` now grows `state.len` sparsely (fixing `ftruncate(2 GiB)` OOM DoS: `ep0006-fat-rw-clean` `phys_free 1,935 -> 188 MiB` + `311 ms` -> `3,635 -> 1,847 MiB` + zero slow `ftruncate`, `exec_total 4,016 -> 7,250`, `+80%`); `dvm_gpu_rpc/wait.rs` hash-spreads `FenceWaiters::arm` with load-before-CAS; `dvm_gpu_rpc.rs` reads `identity()`, `pool_descriptor()`, and `publish_window_quiescent()` lock-free.
  - **Batch 15 (DVM `/dev/kmsg` ratelimit drop + `brokers` convoy):** Added `printk.devkmsg=on` in `tools/xtask/src/kvm/{guest,cloud_hypervisor}.rs` and `tools/hostd/src/runtime/qemu.rs` (eliminating silent Linux 6.12 `/dev/kmsg` drops that caused `ep0011-amdgpu-pool-fault` `dvm-gpu-ready=false`). Updated `cleanup_service_endpoints_for_process` in `kernel/compat/src/user/syscall/linux/ipc_ops{,/service_grants,/tests}.rs` to skip `SERVICE_ENDPOINT_REGISTRY_MUTATION` and `SERVICE_PUBLICATION_SEQ.begin()` when the exiting process owns 0 endpoints (`ep0001-brokers-clean` `exec 4,848 -> 11,859`, `+145%`, `brokers InputReadiness = 0`).
  - **Batch 16 (lock-free `ACTIVE_FENCES` mirror):** Added `ACTIVE_FENCES` in `kernel/io-manager/src/io/dvm_gpu_rpc.rs` so `fence_release`/`fence_release_context` skip `STATE.lock()` when 0 fences are active. `exp-r16-apps`: `wayfuzz` `WF_RC=0` (`gpu-virgl 31,780`, `+9.7%` vs R13, all `err=0`, `wl_commit 8,772–9,396`, `+22%`), `nt-perffuzz` `NT_RC=0` (24/25 `err=0`, `winsock err=8/2678`). Round 16 (`exp-r16-all`, 14×120s): 14/14 `rc=0, crit=0`, all 7 clean lanes at record corpus sizes, `DvmGpuRpcState` spin hits `262k -> 82k` (`-69%`), zero slow `ftruncate`.
  - **Default build SIMD custody fix + 4/4 offline 8-vCPU smokes + default `nt-perffuzz`:** Replaced `poll_kernel_fds` with `poll_kernel_fds_each` in `poll_scan.rs`, `poll_epoll.rs`, and `windows/net_socket.rs` to remove 2 auto-vectorized `movlhps` instructions in `afd_poll`. Passed `cargo test -p kernel-compat --lib windows` (51/51), default `cargo xtask build`, `cargo xtask check`, `git diff --check`, 4/4 offline 8-vCPU smokes (`--app-dmabuf-probe --app-dmabuf-virtio-gpu` 542ms, `--min-ui-fps 50` 369ms, `--gpu-pool-probe --gpu-pool-mib 256` 568ms with `P1..P8` / `4104 pool pages` / `0 node fallbacks`, `--mesa-virgl-probe` 273ms), and default-image `nt-perffuzz` (`NT_RC=0`, `winsock err=11/6495` `0.17%`).
  - **PR formal gate (`bash formal/verify-all.sh --profile pr`) PASSED & SEALED (`profile=pr`, `artifacts=45`, `elapsed_seconds=758`):**
    - All 12 lanes passed: `tlc` (3s), `source-conformance` (40s), `spec-mutations` (3s), `fault-scenarios` (4s), `abi-differential` (3s), `recovery-scenarios` (1s), `implementation-mutations` (5s), `kani` (0s), `ring-proofs` (639s; 256 sources, 737 proofs), `verus` (2s), `concurrency-triangle` (82s; 45 scenarios, 93 atomic edges, 102 herd litmus), `runtime-traces` (5s).
    - Fixed formal/mirror/harness drift without weakening invariants: `formal/concurrency-triangle.toml` (14 `atomic_edge` entries / 18 anchors; checked `dvm_gpu_rpc.rs` `WAITERS_MASK` and `FenceWaiters` ordering), `formal/ring-proofs.d/{retirement-ack-review,ui,lf,ps}.tsv`, `formal/ring-proofs.tsv` (`charge` `MAX_TRACKED_CPUS=1`, `MAX_DEPTH=3` -> Kani `page_charge` timeout to `48.6s`, `0 of 906 failed`, `2/2` cover), `formal/ring-proof-kernel/src/{lane_lf_concurrency,gpu_pool_lease_concurrency,lane_ps_shim}.rs`, `formal/run-source-conformance.sh:2472` (replaced removed `kvm::interactive_deadline_tests::quiet_startup_and_recovery_expire_but_ready_idle_is_unbounded` with `kvm::tests::interactive_ui_session_does_not_force_stop_on_timeout_or_log_heuristics`), `formal/implementation-mutations.tsv:915` (`task-retirement-cleanup-double-claim` bypasses `is_cleanup_claimable`'s `Pending` check while keeping `slot.producer.is_some()`, `killed=1/1`), `kernel/mm/src/memory/charge.rs` (added bounded-stock `!fits` test in `admission_checks_every_limit_on_the_chain`, 11/11 passed, `charge-admission-off-by-one` `killed=1/1`), and regenerated `docs/ai/formal-contracts.generated.md` (`Additional source mappings: 480 -> 481`).
    - `docs/ai/session-handoff.md` is exempt in `formal/binding-exempt-paths.txt`, so this note preserves the PR seal.
- **Not re-run / open / pre-existing:**
  - Comment-only edits (`tlb_shootdown.rs`, `huge.rs`, `cpu_local.rs`, `ipc_ops/subject.rs`, `scheduling_runtime.rs`, `frame_cache.rs`, `heap.rs`) and the `#[cfg(test)]`-only edit in `kernel/mm/src/memory/charge.rs` were made after the default `cargo xtask build`, 4/4 offline smokes, and `exp-final-nt`; `memory::charge::tests` (11/11) and `formal/verify-all.sh --profile pr` ran after them.
  - Pre-existing: `services/vfsd/src/main.rs:341` `rust_eh_personality` blocks host `--bin vfsd --tests`; `op=winsock` still sees `0.17–0.45%` `55–58ms` `code=0` timeouts under heavy load; `fat32_fsck_issue` warnings (`part9` label, `part10` backup boot sector) and fuzz `!EX:0e` warnings remain benign; `check-rust-source-contracts.py` warns `kernel/hal/src/arch/tlb_shootdown.rs: undocumented ordering debt grew 0 -> 6` (non-blocking); `dvm_gpu_rpc.rs:1783` clears `WAITERS[index]` without clearing its `WAITERS_MASK` bit (harmless extra `0` load on IRQ, left untouched to avoid churn).
  - Kept constraints: `FORK_EXECUTORS = 8`, DVM `CONFIG_KCOV` off, `~/.local/share/rustos-disks/os.img` untouched, no `sudo modprobe`, no commit/push.
