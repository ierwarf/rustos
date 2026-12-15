# Session Handoff

Dated evidence, not instructions or proof of the current checkout. Resume with
`git status --short`, `git log -1`, and the live request. `AGENTS.md` is the only
stable repository prefix; use [task router](task-router.md) for owner contracts.
Historical entries prior to 2026-11-25 live in `git log` (e.g.
`git show HEAD:docs/ai/session-handoff.md`).

## PR gate sealed after agy integration (2026-12-15, pi continuation)

- `formal/verify-all.sh --profile pr` sealed (45 artifacts, 400 s) after three
  stale-check fixes: `check-dead-tests.py` now skips `.claude/worktrees`;
  `run-source-conformance.sh` follows the HEAD refactors (Wayland
  `worker_tokens.publish()`, MMIO helpers in `mmio/interval.rs`) and drops the
  QEMU-era `i8042=off,sata=off` clause that no longer exists under Cloud
  Hypervisor (stale at HEAD too); `run-ring-proofs.sh` gives the solo Kani
  re-run 3x the parallel timeout (`kmem_charge` needs ~147 s alone vs 180 s).
- `formal/selftest.sh` passed (162 models). Not run after the seal: new 1/8-vCPU
  KVM boots (earlier boots passed before these script-only edits). No commit or push.

## OS proof integration (2026-12-15, agy continuation)

- Compared the 11 Claude worktrees with the live tree and imported all four
  Wave 3 deltas (HAL/boot, MM/PS/virgl, DVM/protocol, services/FAT) against
  their recorded bases, unioning the proof and RC11 registries. Worktrees
  retained. Linked worktrees no longer count as xtask package roots.
- First integrated pass: 904 native ring tests passed, 164/171 Kani passed;
  seven clock/virgl harnesses timed out. Split the parser and sorted interval
  fold from allocation and added native exhaustive composition and clock
  reference checks. Revalidating the new harnesses and extracted-source
  contract/mutation anchors. All 81 herd7 pairs and 1,101 native contract
  witnesses passed. No PR seal, boot, commit or push.

## DVM GPU display timeout/watchdog/unmap fixes and Loom+Shuttle+herd7 proofs (2026-12-15)

- Root causes fixed for interactive Chrome WebGL2 display death (`build/kvm/`,
  `gpu-frame-present-fences errno=110` → `terminal GPU quarantine quiescence=unproven`,
  not OOM):
  1. Raised hard GPU render hang budget `DVM_GPU_RENDER_MAX_BUDGET_US` /
     `GPU_MAX_BUDGET_US` / `RUSTOS_GPU_RENDER_MAX_BUDGET_US` / `FrameTimeoutUs`
     from `50_000` µs to `500_000` µs (500 ms) across
     `libs/driver-domain-protocol/src/gpu.rs`,
     `driver-domains/linux/package/rustos-dvm-display/src/{rustos-dvm-gpu-runtime.c,rustos-dvm-gpu-probe.c,rustos_dvm_ivshmem_uio.c}`,
     `formal/dvm-gpu-compositor/{DvmGpuCompositor.tla,DvmGpuCompositor.cfg}`, and
     docs (`DVM_GPU_FRAME_TARGET_US = 16_667` µs and
     `UI_INPUT_TO_PRESENT_HARD_LIMIT_US = 50_000` µs remain unchanged).
  2. Fixed `atomic_gpu_page_flip` in `rustos-dvm-display.c` which previously
     clamped `render_fence` waits to `commit_started_ns + 100 ms` before render
     completed; render now gets its full `render_deadline_ns` (bounded by
     `operation_deadline_ns`), and the separate 100 ms pageflip cap starts once
     `render_fence` completes.
  3. Raised `DISPLAY_FRAME_HARD_WATCHDOG_NS` to `1_000` ms, bounded
     `render_deadline_ns`/`operation_deadline_ns` monotonically across upload
     and draw in `rustos-dvm-gpu-runtime.c`, and hardened `gpu_watchdog` with a
     terminal `GPU_WATCHDOG_FIRED` (`UINT64_MAX`) sentinel + disarm-before-rearm
     CAS so `gpu_watchdog_arm`/`tighten` cannot tear expired metadata or
     resurrect a fired/disarmed watchdog.
  4. Fixed `UserProcessState::external_physical_overlap_segments` in
     `kernel/ps/src/user/process_state.rs` returning `(start, len)` instead of
     `(start, end)` — which caused `munmap` of GPU atlas `DisplaySurface`
     mappings during DVM offline recovery to fail with
     `mm-unmap-leaf-refused arg1=0x16` (`EINVAL`).
  5. Fixed `pagerd` `init_shared` to initialize `SHARED_PAGER` before
     `CONTROL_ENDPOINT` `Release` publication and fixed
     `formal/ring-proof-kernel/src/a_pager_slot_shim.rs` for `super::file_refs`.
- Added Loom + Shuttle + herd7 RC11 proofs for all three uncovered lock-free
  atomic seams (`formal/ring-proofs.d/{dvm_gpu_watchdog,pager_file_denial,pagerd_worker_gate}.tsv`,
  `libs/driver-domain-protocol/src/gpu_watchdog.rs`,
  `kernel/compat/src/pager/denial.rs`, `services/pagerd/src/worker_gate.rs`,
  `formal/litmus/rc11/{dvm_gpu_watchdog_publish,dvm_gpu_watchdog_tighten,pager_file_fault_denial,pagerd_worker_lock}.{litmus,mutant.litmus}`,
  `formal/concurrency-triangle.toml`):
  - `check-ring-proofs.py`: 179 sources, 481 proofs (295 loom+shuttle).
  - `check-concurrency-triangle.py` + `run-herd.sh`: 45 scenarios, 37 atomic
    edges, 46 litmus baseline/mutant pairs — all passed.
- Verified: `make -C driver-domains/linux rebuild-display`, `cargo xtask verify-dvm`,
  `TLC DvmGpuCompositor` (114,940 distinct states), `formal/run-dvm-timeout-tests.sh`,
  `formal/run-herd.sh` (46/46), `ring-proof-kernel` Loom+Shuttle suite,
  `cargo xtask check`, `cargo xtask cost-check` (26/26),
  `cargo xtask formal-contracts test` (25 selections, 996 tests, 1,052 associations),
  unit tests (`driver-domain-protocol` 64, `kernel-ps`, `kernel-compat`, `pagerd` 61),
  `cargo xtask build`, and single 8-vCPU `kvm-smoke --chrome-gpu-launch-probe --gui-dvm-surfaces`
  (passed in 37 s, 8 fenced virgl WebGL2 frames + 15 s hold, 0 panics / 0 unmap refusals).
- Not verified: full formal PR seal (`formal/verify-all.sh --profile pr`),
  long interactive tetr.io soak (user can test directly via F5), and pre-existing
  unrelated `formal/check-dispatch-source-contracts.py` failure in `signals.rs`.
  No commit or push.

## Ring 0 cache-hit fast path, 4-worker pagerd, and exec-verity evaluation (2026-12-15, follow-up)

- Implemented and kept:
  - Ring 0 lock-free, allocation-free cached-file COW hit fast path
    (`kernel/mm` `map_current_prepared_cached_file_cow_at`, `kernel/compat`
    `try_pin_resident_prefix_stack` + `try_serve_cached_file_hit_fast`),
    halving Chrome `pager-file` dispatches (`3,072` → `1,536`).
  - 4 concurrent fault workers in `services/pagerd/src/main.rs` with exclusive
    `FAULT_IO[0..4]` and `PAGER_LOCK`-guarded shared control endpoint.
  - Fixed dead-code read-only `clean_cache::bind` on `OPEN` in
    `services/vfsd/src/state_storage.rs`.
  - Fixed 4 real bugs uncovered during testing:
    1. `libs/rustos-user-abi/src/pager/region_edit.rs`: allow
       `VM_OBJECT_FILE_PRIVATE` to toggle protections within its admitted
       `object.rights` ceiling (never exceeding ceiling, never W+X).
    2. `kernel/compat/src/user/syscall/linux/library_object_ops.rs`: release
       `SERVICE_ENDPOINT_REGISTRY_MUTATION` (`class=21`) before `REGISTRY.lock()`
       + page supply in `fault_op` (fixed multi-worker lockdep panic at
       `ipc_ops/subject.rs:28`).
    3. `kernel/compat/src/pager.rs`: retry on `Stale` VMA generation in
       `try_serve_cached_file_hit_fast` and `dispatch_file_fault` instead of
       delivering SIGSEGV.
    4. `kernel/compat/src/user/syscall/linux/{mm_query_ops.rs,mm_direct_ops.rs}`:
       use `try_with_process_state_mut` instead of panicking
       `with_process_state_mut` (fixed `kernel/ps/src/multitask/mod.rs:338`).
- Evaluated and removed:
  - Signed 32 KiB `exec-verity.bin` lazy executable paging worked end-to-end
    and cut Chrome `snapshot_us` from `570 ms` to `3.5 ms` (`ech1`), but Chrome
    touches ~211 MB scattered across its binary before WebGL, inflating random
    faults (`7,680`) and `storaged stall_us` (`4.89 s`) and regressing
    `WebGL_ms` from `2,668 ms` to `8,344 ms` (3.1x slower). Reverted cleanly.
  - Unlocked `detach_immutable_read_source` in `vfs_library_read` and
    `read_mapped_file_on` for `cacheable_len` in `vfsd` were also reverted
    because they bypassed `file_bytes_cache`/`block_page_cache` and inflated
    `storaged` readahead stalls.
- Verified: `cargo xtask check`, `rustos-user-abi` (174), `storage-fat`,
  `kernel-mm` (234), `kernel-compat`, `pagerd`, `vfsd` (316), `loaderd`,
  `cargo xtask cost-check` (26/26), `cargo xtask formal-contracts test`
  (25 selections, 990 tests, 1,046 associations), and KVM `build/lazy/`:
  `flib`/`fmap` passed; single-run `hch1` (Chrome 8v WebGL) and `hka1`
  (KakaoTalk 8v desktop) passed with 0 panics and 0 user faults.
- Not verified: repeated-run variance cohorts (single run per user request),
  full formal PR seal (`formal/verify-all.sh --profile pr`). No commit or push.

## Lazy file-backed demand paging completed and measured (2026-12-15)

- Completed end-to-end file-backed demand paging (`VM_OBJECT_FILE_PRIVATE`) for
  immutable Linux `MAP_PRIVATE` and Win32 `NtMapViewOfSection` views (started
  in the preceding `pi` session): lazy VMA admission pinned via `FileVmaPins`,
  `pagerd` fault resolution via `LIBRARY_OBJECT_OP_FAULT_QUERY` /
  `LIBRARY_OBJECT_OP_FAULT_SUPPLY` + `VFS_IPC_OP_LIBRARY_READ`, syscall
  `usermem` + `mlock`/`MADV_POPULATE_*` file-private population, and
  `NtProtectVirtualMemory` materialization before anonymous privatization.
- Fixed four defects discovered during completion and KVM validation:
  1. `FatVolume` read-only `MapRegistry` eviction (>1,024 planned files) bumped
     `identity.generation`, causing KakaoTalk to hit `pager-file-refusal errno=5`
     (`EIO`) and crash with `exit(5)`. Read-only `FatVolume` now keeps a stable
     `immutable_generation` and enforces `read_only` in `FatDisk::write`.
  2. `dispatch_file_fault` could not distinguish `PAGER_ACTION_RETRY_AFTER`
     from `PAGER_ACTION_DENY` before deadline expiry; generation-bound
     `DENIED_FILE_FAULT_TOKENS` now separates explicit denial from transient
     retry/VMA-rewrite, and `pagerd` no longer retries `ESTALE`.
  3. `library_cache::Registry::create` rejected `pagerd` manifest warm sealing
     when an early-boot process had already created a `State::Demand` object for
     the same file (`--library-map-probe` failed). Warm `State::Sealed` objects
     now supersede early `State::Demand` objects in `find()` while existing
     demand VMA handles remain valid.
  4. `mmap_cost_probe::validate_mmap_cost_log` now rejoins 256-byte split
     `user-debug payload=` lines. Also added `pin_resident_prefix` + maximal
     unmapped prefix batch mapping, raised `VFS_LIBRARY_READ_MAX_BYTES` to
     `60 KiB` and `LIBRARY_OBJECT_MAX_OBJECTS`/`LIBRARY_DEMAND_MAX_OBJECTS` to
     `1024`/`896`, and moved `pagerd` `Custody` off the 64 KiB warm-worker stack.
- Verified: `cargo xtask check`, `storage-fat` 61, `rustos-user-abi` lib,
  `kernel-compat` 710, `pagerd` lib, `syscalld` lib, `vfsd` 316, `xtask`
  `mmap_cost_probe` 6, `cargo xtask cost-check` (26 boundaries), and
  `cargo xtask formal-contracts test` (25 selections, 988 tests, 1,042
  associations). KVM evidence
  in `build/lazy/` and `docs/ai/performance/file-read-path.md`: 1v `dlib` and
  `dmap` (`0 MiB` resident at mmap, 4/16 MiB post-close split + fork COW +
  SHA-256) passed; 8v idle Chrome (`dch1`–`dch3` vs `bch`/`bch2`) `connect_ms`
  1,604/1,385 → 409/443/443 ms, `host_configure_ms` 4,045/4,422 →
  1,360/1,614/1,769 ms, `WebGL_ms` 4,978/5,082 → 2,030/2,668/2,738 ms; 8v idle
  KakaoTalk (`dka1` vs `bka`/`bka2`) `connect_ms` 1,674/1,658 → 827 ms,
  `host_configure_ms` 9,842/9,993 → 7,879 ms. Zero `pager-file-refusal`.
- Not verified (additional KVM runs stopped at user request): 50% host CPU
  pressure runs (`dchp`/`dkap`), KakaoTalk repeat runs, `waitprobe`/`winlat`
  reruns on the final build, interactive F5 session, and full formal PR seal.
  No commit or push.

## Desktop input stall, startup and wait follow-up (2026-12-14, late)

- Original Cloud Hypervisor interactive failure: `uiserver` watchdog in input
  after 3482 ms, then Wayland clients disconnected. Fixed a recursive dialog
  lock when an owner is raised; regression in `wayland/tests.rs`. 8v interactive
  `kvm-run` in a virtual Wayland session: launch win-ui-test via the desktop,
  both windows acknowledged, virtio tablet click on parent received, six further
  ticks, SIGINT and interactive acceptance rc 0. Relay EOF during teardown. Not
  a replay of the original long multi-app session; no original stack captured.
- Earlier GUI experiments failed: active screendump hit the already known
  `gpu-frame-present-fences` timeout; `--min-ui-fps` selects the DVM selftest
  input and did not deliver the external click. Neither counts as acceptance.
  Live GPU readback still needs separation from the device loop. The failed
  probe CPU snapshot still needs a Cloud Hypervisor backend instead of HMP.
- A separate 1v smoke failure (`gw1`) captured block logs splitting the GPU
  proof line in two places. Publish one bounded kmsg record; no parser bypass.
  `dev-display`, `rebuild-display`, `cargo xtask verify-dvm`, two 1v and both
  idle/50% pressure 8v wait runs passed after the fix. `gw1` completed the
  probe but failed boot acceptance, as did the earlier `cw1`; `cwp` failed
  trace binding while sources changed. See the retained failures and results
  under `docs/benchmarks/evidence/wait-latency-2026-12-14/recheck/`.
- Short timer edges, BSP rearm ordering, committed-signal retry and verified
  blocked-reader setup: `docs/ai/performance/wait-latency.md`. Linux 20/20,
  Win32 14/14 at 1v/8v and 8v under 50% pressure. Remaining: variable ms waits,
  SMP wake and Windows create/join tails. No general tail improvement claimed.
- Windowed Win32 and ELF reads, FAT cache policy, Wine TTC metadata-only
  enumeration: `docs/ai/performance/file-read-path.md`. Startup excludes the
  executable snapshot; Chrome uses offline WebGL2, KakaoTalk measures first
  configure not login. Temporary syscall diagnostics removed. Local work logs
  and scripts: `build/latency-resume/` including the preserved `crash/`.
- `cargo xtask check`, kernel-compat 708, vfsd 316, kernel-ps linux_thread_state
  10, HAL timer 5, uiserver 417, rustos-user-abi 172, xtask dvm_gpu 3 passed;
  corrected stale netd v11 ABI assertions and mutant. Ring registry check
  and focused HAL rearm Loom/Shuttle passed. Not run: full formal PR gate;
  SMP boots warned unsealed. No commit or push.

## Wait/wake latency measured; sigwait poll and Win32 exit-wait lost wake fixed (2026-12-14, night)

- Scope: paths no bench timed (real-length sleeps/timeouts, blocking thread and
  process round trips, signal delivery, Win32/PE). New probes `apps/waitprobe`
  (Linux, 20 cases) and `apps/windows/win-latency-probe` (PE, 14 cases), run via
  `kvm-smoke --launch-desktop`; owner doc, tables and host recipe:
  `docs/ai/performance/wait-latency.md`; per-run extracted probe lines:
  `docs/benchmarks/evidence/wait-latency-2026-12-14/`. Full debugcon logs were
  kept outside the repo (side-session notes folder `wait-latency-raw-logs/`).
- Fixed (measured before/after, same day): `rt_sigtimedwait` polled with
  `rtc::sleep(1)` because a masked waited signal never woke its thread →
  `LinuxThreadState::sigwait_set` + `signals::queue_wakes`; sigwait ping-pong
  1v 1,020 µs → 9.4 µs, kill ping-pong 1,019 → 10.4 µs. Win32: exit announced
  before retirement + liveness sampled outside the waiter lock = lost wake;
  8v `WaitForSingleObject(thread, 10 s)` returned after 10 s →
  `WaiterTable::announced_exits`; then exit-code queries returned STILL_ACTIVE
  for a released waiter → recorded thread/process exit codes win. 8v winlat
  14/14 (join p50 356 µs). `--launch-desktop` pre-check now refuses
  NoDisplay/Hidden/non-`none` entries that runtimed never registers.
- Verified: `cargo xtask check` (rc 0 after each fix), kernel-ps
  `linux_thread_state` 9 (new `a_blocked_signal_wakes_only_a_thread_waiting_for_it`),
  kernel-compat `windows::sync` 22 (new
  `an_announced_exit_signals_a_thread_or_process_that_still_reads_alive`),
  kernel-compat `sig` 21, xtask `launch_desktop` 5; KVM 1v/8v waitprobe 20/20,
  1v/8v winlat 14/14. One 1v winlat boot exited 1 on a missing
  `uiserver: gpu-compositor active` marker with the probe complete (debug sink
  discarded bytes that boot); the identical rerun passed.
- Not verified: formal PR profile (8v runs warned "not sealed"), Loom proof for
  the sigwait arm/recheck (it reuses the nanosleep protocol; no new atomics),
  repeated-run distributions (1–2 runs per cell). `rustos-user-abi` lib tests
  had 2 failures before and after (`NETD_IPC_ABI_VERSION` in another session's
  uncommitted netd work), not from this change.
- Remaining (measured, cause hypothetical): timer overshoot p50 3–7x and p99
  10–50x host (slack 1 ns); `nanosleep_1us` bimodal 4 vs 54 µs; 8v cross-CPU
  wake 3–5x host (futex 39 µs); `clock_gettime` ~0.45 µs/call (no vDSO path?);
  Win32 64 KiB file I/O 2–4x host Wine. Threads killed by a Win32 process exit
  are announced only as the process exit (tid 0). `kill(0|-pgid)` is still
  ENOSYS (`futex_thread.rs` `syscall_linux_kill`).

## Chrome 4K frame drops fixed: virgl shadow traffic (2026-12-14, evening)

- Root cause (measured, not inferred): the new per-render-file
  `virtgpu-profile:` line showed Chrome's GPU process inside `EXECBUFFER`
  ~860 ms of every second at 4K60. Every exec uploaded the whole shadow of
  every mapped listed BO and read it all back after the fence: ~460 MB/s each
  way through 1 MiB RPCs, while the real GPU fence time was ~110 ms/s. The
  earlier 1/32 sampled timings showed `shadow_bytes=0` only by sampling luck.
  Chromium 157 without `wp_presentation` paces viz on swap acks, so a GPU
  thread that cannot finish a frame in 16.7 ms became ~34 DVM flips/s.
- Fix, three parts: (1) `virtgpu_render/exec_sync.rs` parses the copied virgl
  stream (command table audited against virglrenderer 1.3.0) and syncs only
  `COPY_TRANSFER3D` source ranges and GL-buffer `TRANSFER3D` byte ranges;
  readback only for host-written ranges. Custom/imported objects, texture
  transfers, copy-region operands, staging inline writes and any unaudited
  command fall back to whole-object sync. (2) The DVM worker keeps one
  whole-object mapping per handle instead of MAP+mmap+fault+munmap per chunk.
  (3) Ring0 keeps up to four copy-only upload chunks in flight
  (`gpu_rpc::submit_for_generation`/`wait_for_generation`), always drained
  before the submit or an error return; documented in `abi/gpu-rpc.md`.
- Results (all `build/chrome-4k-perf/`, 14 s VP9 fixture, 8 s window):
  baseline `instr16` 216/482 dropped; range sync only `sync16` 84/481;
  +maps +pipeline `pipe16` 3/480; +GL-buffer TRANSFER3D ranges, 6 GiB:
  `tx16` 1/480 (59.95 fps, ~60 DVM flips/s, uploads 747 MB/s = video rate,
  0 B readback, exec ~400–450 ms/s), `tx8` (8 vCPU) 4/480, `tx16-30` (4K30)
  0/240. Host-native Chrome was 2/480. Also passed: WebGL2 launch probe
  (`webgl16`, fenced readback + queries; whole fallback exercised), Mesa virgl
  probe (`mesa4`, 16 checks), boot virtgpu ioctl probe (13 checks),
  `cargo xtask check`, kernel-compat 706, io-manager 115, uiserver 417 tests,
  DVM native witnesses, signed DVM rebuild (`rebuild-display`).
- New diagnostics kept: `virtgpu-profile:` (1/s per active render file,
  replaces the sampled `virtgpu-timing:`), and `client_frames/client_avg_us/
  client_max_us/client_late` in uiserver's callback profile (callback `done`
  to the same surface's next `frame` request).
- Not verified / open: no formal PR seal; F5 interactive session with a
  real YouTube 4K stream not re-run (network/decoder path differs). One
  `map16` run had Chrome's browser process (not the GPU process) segfault
  with a NULL read after two `ipc-service-reply-timeout` milestones on its
  own threads; that image was built while I was editing kernel sources, and
  five later runs did not reproduce it (`map16-fail.debugcon.raw`). Cause
  unknown. Remaining exec time is still a synchronous fence wait per submit
  plus ~0.5 ms/RPC copies; true zero-copy needs the A0v GPU-pool window for
  virtio-gpu GEM pages.

## Chrome 4K playback investigation (2026-12-14)

- Preserved the online F5 session before starting a private cohort in
  `build/chrome-4k-perf/`. Its 2880×1800 scanout had transient 27–64 flips/s,
  1.7–2.5 ms average DVM render cost and normally zero queued submissions;
  no display overrun or watchdog. No browser end-to-end counters for that
  particular YouTube clip. The offline fixture is deterministic 14 s
  3840×2160 VP9 60 FPS, SHA256
  `d905c3614212637f8a8944f48fae8999a88eeb807a64003f529f645c899e4a19`.
- New `--chrome-4k-probe` uses the offline private profile and measures eight
  seconds after two media seconds of warmup; user disks are untouched. 16 vCPU,
  6 GiB: automatic/2/4/8 decoder counts all accepted, but 207–225 of ~480
  frames dropped, buffer floor ~4 s, and 32–35 actual DVM flips/s for the
  sustained windows. Browser callback `presentedFrames` is not scanout FPS.
  Sparse guest timings: sampled Chrome execs generally ~0.2–0.4 ms and no
  mirrored shadow bytes. VP9 decoder processing p95 ~14.5–16.5 ms on auto/4/8;
  forcing 2 worsened it to 23.5 ms. Same Chrome 157 on host Linux with hardware
  decode disabled dropped only 2/480 despite p95 18.2 ms; host refresh (120 Hz)
  and scale differ. This argues against raw decode cost alone as the limit.
- Tested stable-only and 8 ms Wayland callback pacing and a temporary
  uncapped Chrome run. Neither Wayland change improved actual flips; uncapped
  Chrome degraded to ~9.5 DVM flips/s and introduced 2.5 s of frame starvation
  despite the same buffered media. None of those knobs is enabled by default.
  The one applied compositor improvement flushes render-generated virgl
  buffer releases before blocking, without changing buffer lifetime or GPU
  fences. Its two repeat runs still gave ~34 flips/s and 210/211 drops.
  Final signed image, three accepted parallel KVM boots (all exit 0):
  8/16 vCPU at 4K60: 219/480 and 217/481 drops, both ~34 DVM flips/s;
  16 vCPU at 4K30: 41/240 drops and ~25 flips/s. Neither is native parity.
  Final 4K60 runs sampled 17 Chrome execs each, all shadow_bytes=0, with
  median RPC plus fence 311/263 µs. These runs have uiserver profiling enabled;
  don't compare JS callback percentiles against unprofiled runs as an A/B.
  Workspace check, 258 xtask KVM tests, 22 runtimed diagnostic tests, the
  buffer-lease test, 14 virtgpu tests, and signed DVM verification passed.
  No PR seal. Host, guest, DVM logs and clip hashes are under
  `build/chrome-4k-perf/`. A Chrome startup trace attempt
  (`chrome-trace16.log`) completed playback but saved no trace to its private
  scratch partition; do not treat it as timeline evidence. The next discriminator
  is a collected Chromium timeline across begin-frame, decode, composition,
  swap ACK and actual Wayland presentation, rather than more decoder flag tuning.

## F5 black display: bound the DVM completion worker (2026-12-14)

- Copied the 17:02 interactive failure to `build/black-screen-fix/`: DVM
  probe/virgl and the nonblack local KMS prime succeeded, but the display relay
  entered RR then logged `SIGXCPU RLIMIT_RTTIME` before any live frame. RustOS
  uiserver retried GPU completion (`ETIMEDOUT`), followed by a CPU 9 exact TLB
  ACK watchdog (`0x249`) at ~19.5 guest seconds. The warning alone does not
  prove hard-limit termination, and the TLB cause remains separate/unproven.
- Keeping just the first frame under normal scheduling restored the first
  live frame in two 16-vCPU offline GPU-RPC smokes (one under 50% host pressure),
  but both logged display `SIGXCPU` afterwards despite exit 0, so cold-only
  admission was insufficient. Idle uiserver ticks are not evidence of flips.
  The replacement runs all staging/render/KMS under normal scheduling with
  the preserved watchdogs. Every authenticated, fenced present hands off only
  the completion write to a blocking RR9 worker with unchanged 50/100 ms limits.
  Its first success gates active readiness; KVM requires the new marker within
  the current attempt and rejects display RT overruns even after readiness.
- DVM cache reuse is allowed for the missing-to-explicit-disabled GPU pool
  simulator default, never simulator activation or removal of an enabled
  simulator. Config-cache selftest, native DVM watchdog witnesses, 257 xtask
  KVM tests, the rebuilt signed DVM artifact (50 modules), and the signed
  RustOS build passed. `product-soak16.log` under `build/black-screen-fix/`:
  16 vCPU/6 GiB, product GUI+network+block, private disk, 50% pinned host load
  and DVM input loopback, 65 s hold, parallel KVM acceptance and exit 0.
  `product-soak16.dvm.log` reached 4,367 completed flips with no display RT
  warning, present timeout, or exact TLB ACK panic in the paired logs.
  Persistent F5 disks, the GTK viewer session, and the formal PR gate were
  not exercised by this soak.
- `product16.png` shows actual WayClick desktop pixels at 2880x1800 source
  resolution. Both 28 s screenshot runs logged `gpu-frame-present-fences`
  `ETIMEDOUT` around final capture after 1,929/1,922 flips despite exit 0.
  This is separate from the RT warning. `handle_screendump` serves a blocking
  GPU readback and socket write on the live virtio-GPU device loop (see the
  prior Chrome capture evidence below); keep it out of active load holds.
  xtask now checks guest liveness/relay faults after readback, before teardown.
  `capture-guard16.log` verified pixels but correctly exited 1 on the same
  fenced-present timeout, after a clean 12 s hold.
  A full fix needs scanout export/readback decoupled from that device loop,
  without extending the frame deadline or treating diagnostic pixels as
  continuing scanout. No change to the exact TLB protocol.

## Network continuation: UDP RX ring and DVM TCP control (2026-12-14)

- Phase 2: the live UDP receive path now shares a sealed, separate 32×32-cell
  arena (`libs/rustos-user-abi/src/udp_rx_ring.rs`, `services/netd/src/udp_rx.rs`,
  `kernel/compat/src/user/syscall/linux/stream_tx/udp.rs`). Ring0 owns the exact
  consumer cursor; netd owns UDP policy and synchronous TX. `recvfrom`,
  vectored `recvmsg` / `recvmmsg`, and read-only `poll` use it. Tests exercise
  zero-byte records, `MSG_PEEK|MSG_TRUNC`, FIONREAD, policy-enabled IPC on the
  same FIFO, a 40-record refill/batch, and peer filtering over cursor wrap.
- KVM evidence: `build/udp-rx-resume/final-on-4-{1,2}.log` accepted on 4 vCPU
  (two boots). UDP empty recv 375–380 ns, poll0 440–442 ns, UDP RR p50 69–81 us,
  burst 2000/2000. At 50% pinned host CPU pressure: full 4-vCPU smoke accepted,
  empty recv 395 ns, poll0 580 ns, RR p50 86 us, burst 2000/2000. Prior 4-vCPU
  samples without the ring: empty recv 29.7–67.0 us, UDP RR 211–216 us,
  burst 1102–1204 / 2000; this is historical, not a fresh toggle A/B. Native
  Linux's loopback RR remains faster. 1-vCPU recheck passed the network portion
  (61 us UDP RR p50) but missed the UI compositor acceptance marker. An early
  4-vCPU boot completed netprobe then panicked in retained process exec staging
  (`kernel/ps/src/multitask/mod.rs:337`) with a nested TLB panic; cause not
  isolated. Both failed whole-smoke snapshots were partial (monitor absent).
- `cargo xtask check`, netd 155 passed (3 ignored), ABI/compat tests, Loom/Shuttle
  P3 26/26, herd7 42 pairs plus mutants, and formal selftest passed on the UDP
  batch. No PR seal. Duplicate UDP wake was removed: the published head owes
  the ordinary netd readiness-generation wake, including when another reader
  drains the record first. Only refill space uses the explicit ring arm.
- Phase 3 baseline: `--dvm-net-bench` runs a per-run host-loopback TCP fixture
  through DVM/passt. Two unsealed 4-vCPU smokes accepted and independently
  verified all 8 MiB in each direction (upload 75 / 96 MiB/s, download 167 /
  156 MiB/s). Final run ring totals TX 5882/5882, RX 9150/9150
  produced/consumed, including control traffic. See `dvm-tcp-4*.log` under
  `build/udp-rx-resume/`. Host peer and acceptance-contract tests, final
  workspace check and 26 static cost boundaries passed. This is not physical
  NIC, throughput saturation, or offload evidence. Large segments/GSO, phase 4
  IPC lane and phase 5 stack sharding are still not implemented.

## Network resume from Claude f9b91330 (2026-12-14, historical snapshot)

- Claude's last network turn did **not** finish phase 1: 1-vCPU run 2 got
  exactly 16,777,212 / 16,777,216 bytes with the prefix intact; 16-vCPU run 3
  stalled in the blocking stream. Original debugcon sequences are
  `build/kvm/debugcon-history/1797230242123-293228.log` and
  `1797230481803-294492.log`. The old harness accepted failed benchmark end
  markers; `--net-bench` now requires `tcp=ok udp=ok`.
- Phase 1 follow-up: SHUT_WR no longer retires the RX slot. Both shutdown
  and graceful close defer FIN until admitted payload is ACKed, including
  builds without the stream ring. smoltcp 0.13 can process FIN on a segment
  after clipping its payload at the scaled receive window; deferring FIN
  removes this local path to a short stream without changing peer policy.
  Netd v11 uses an opt-in, byte-free receive handoff to avoid parking an IPC
  worker on the old queue after ring attachment. Fusion tests edges at copy
  commit from the live shadows; temporary FUSEDBG was removed.
- Phase 2 partial: poll/FIONREAD/MSG_PEEK now use the UDP packet already in
  smoltcp rather than allocating and staging a second copy (including empty
  datagrams and connected-peer filtering); UDP shared ring is **not** wired.
  Phases 3–5 are not implemented. Handoff requirements and recommended order
  are in `docs/ai/performance/network-turn-plan.md`, section 6.
- Evidence in `build/net-resume-evidence/`: final 1-vCPU smoke (v11 + UDP
  changes) passed (exit 0), both 16 MiB streams arrived intact, gateway traffic
  verified, TCP stream poll/blocking 168/149 MiB/s, TCP/UDP RR p50 12/236 us.
  4-vCPU smoke also passed on the same staged image (305/300 MiB/s, 22/211 us).
  After the additional ring-disabled deferred-FIN poll fix, the restaged 1-vCPU
  guest passed both network tests (162/157 MiB/s, 13/243 us) but full smoke timed
  out on the `uiserver: gpu-compositor active contract=3` marker. The same
  restaged image passed 4-vCPU smoke (exit 0; 323/152 MiB/s, 29/216 us).
  Final 16-vCPU bench and gateway passed in the guest, TCP stream 233/294 MiB/s,
  TCP/UDP RR p50 46/221 us, but full smoke failed (exit 1). Both the initial and
  final 16-vCPU boots hit `tlb-ack-liveness-timeout` after network evidence
  (`kernel/hal/src/arch/tlb_shootdown.rs:1102`: target/APIC 9/9, then 15/15).
  UI readiness was missing and the failure snapshot is partial because the
  guest monitor was unavailable. The panic's cause is not isolated; do not
  weaken the exact-generation ACK or the watchdog. Need well-instrumented
  shootdown target custody before trusting 16-vCPU scaling results.
- `cargo xtask check`, 154 netd tests (3 ignored), compat handoff decoder and
  xtask benchmark gate tests passed. P3 Loom/Shuttle 24/24, herd7 40 pairs
  including mutants, and formal selftest passed. Fixed selftest's stale inputd
  witness path (now checks the queue handoff implementation used by the proofs)
  and documented two generated-code `dead_code` allowances. `cargo xtask
  cost-check` passes all 26 scopes after reviewing only the two fused-stream
  boundaries and inventorying both alternate copy sites and the pump loop.
  No PR seal,
  firmware, real NIC or external throughput validation. Existing TCP ring behavior outside the tested
  ordinary RX contract (notably `MSG_WAITALL` / timeout changes after attach)
  still requires end-to-end queue-custody validation before wider adoption.
- Host baseline (`gcc -O2 -pthread`, `netprobe --bench-only`, 3 runs each,
  host CPU affinity versus guest vCPU topology, not identical hardware
  allocation): single CPU TCP stream 380–436 MiB/s, TCP RR p50 23–27 µs,
  UDP RR 20–24 µs, empty UDP recv 530–637 ns; 16 allowed CPUs TCP stream
  478–514 MiB/s, TCP RR 23–30 µs, UDP RR 22 µs, empty recv 635–1042 ns.
  All six host runs got `tcp=ok udp=ok`. Only loopback is benchmarked; the
  smoke's gateway round trip proves DVM traffic, not external throughput.

## Network to native-Linux parity: phases (2026-12-14, historical snapshot)

- Goal (user): TCP and UDP at or above native Linux. Native baseline = the
  same `netprobe` bench built with host gcc and run on the host (bare metal,
  `RUSTOS_NETPROBE_BENCH=1 RUSTOS_NETPROBE_QEMU=1`): TCP stream 1.3–2.5 GB/s,
  TCP RR p50 23–27 µs, UDP RR p50 22–38 µs, empty UDP recv 0.7–1.1 µs, UDP
  send 6–11 µs/datagram.
- Phase 1 (local TCP fusion) implemented: `libs/rustos-user-abi/src/stream_fuse.rs`
  (claims/unfuse), compat `stream_tx.rs` (`fuse`/`unfuse`/`pump`/direct copy,
  DETACH refuses fused), broker ops `0x801a/0x801b`, netd `StreamTx::{fused,
  fusing}` + `fuse_local_streams` (owner turn) + unfuse-first on every detach,
  fused readiness progress for ET epoll. Loom/Shuttle `p3-fuse-*` (mutation
  checked). First KVM: fused TCP RR p50 22 µs (16 vCPU) / 15 µs (1 vCPU).
  Streams did not fuse at first (pipeline never idle); now a `fusing` state
  stops netd's TX drain until the stacks are empty, then fuses with queued TX
  bytes and Ring 0 pumps at once. TEMP `FUSEDBG` debug lines in netd
  `stream_tx.rs` fuse_with/unfuse_with must be removed before finishing.
- One 1-vCPU run showed a single 1.0 s receive gap on the poll+recv stream
  before streams could fuse; not reproduced in the next run; cause unknown.
- Suspected (unverified) pre-existing ET-epoll race on unfused rings: data
  arriving after the app drains to EAGAIN but before netd observes the empty
  ring publishes no new generation (observation is a boolean level).
- Next phases: 2 UDP datagram ring, 3 large segments/offload over the DVM ring,
  4 lane-eligible netd receive, 5 multi-core stack sharding. Also consider
  raising `STREAM_RING_SLOTS` (16, shared by all streams; fusion uses two).

## TCP/UDP local path: lost loopback wake and UDP round trips (2026-12-14)

- New measurement: `kvm-smoke --gui-dvm-surfaces --dvm-network-shmem
  --exercise-network --net-bench` (netprobe `RUSTOS_NETPROBE_BENCH=1`, see
  `docs/ai/commands.md`). 127.0.0.1 only; external/DVM throughput not measured.
- **Fixed lost wake (TCP):** egress after the stack pass in
  `run_readiness_turn` (stream TX drain, a reopened window's update) reflects
  local segments into `loopback_rx`, but the turn did not report owed work, so
  the owner parked until the 100 ms idle backstop. 1 vCPU 16 MiB loopback
  stream: 42 → 396–401 MiB/s (poll+recv), largest receive gap 146 ms → 8–13 ms;
  blocking recv 100 → 174–353 MiB/s (remaining 10–23 ms gaps look like
  scheduler slices on one CPU, not measured further). Native regression
  `stream_egress_leaves_loopback_owed_until_an_ingress_pass`.
- **UDP:** blocking send/recv and INET poll waits are tried inline before the
  blocking-pool hand-off (was: always a worker thread hop). UDP/ICMP queries and
  receives no longer owe an owner turn (`poll.rs`, `socket_io.rs`; the old
  test asserting the opposite was renamed and inverted: staging emits nothing).
  16 vCPU: UDP RR p50 439 → 214–275 µs, empty nonblocking UDP `recv` 98 (with a
  full owner turn after each) → 25–28 µs (37 on 1 vCPU), per-datagram blocking send 73 → ~57 µs.
- Loopback TCP/UDP frames skip checksum computation (ICMP keeps it). Not
  separately measured.
- Variance: 16-vCPU TCP stream ranged 553–1408 MiB/s on the same code before
  the wake fix and 691–1199 after (three boots); there is one pre-change 16-vCPU sample only,
  so no 16-vCPU TCP throughput claim either way. TCP RR p50 is 31–65 µs.
- Remaining UDP cost is structural: ~20–40 µs per netd call (1 vCPU ~21–28 µs,
  so not only cross-vCPU wake) and ~10 netd calls per poll-based UDP round
  trip. netd replies with plain `IPC_REPLY` and parks in
  `NET_RECV_WITH_SENDER_BOUNDED`, which the resident IPC lane (~2.5 µs) does not
  serve. Options: a UDP datagram ring like the TCP stream ring (no per-datagram
  IPC), or a lane-eligible bounded netd receive. Not started; ABI decision.
- Evidence: netd 148 native tests, runtimed/xtask contract tests,
  `cargo xtask check`, `build-user`, ring-proof p3 lane 20/20 (new
  `p3-blocking-inline-handoff` Loom+Shuttle; disabling the `EpochWake` wake
  makes Loom deadlock), `formal/run-herd.sh` 39 pairs + mutants, KVM network
  smoke passed on 16 and 1 vCPU. No formal PR seal, no external-network or
  Chrome run.

## Pre-GPT-5.6 line-level audit (2026-12-14, second pass)

- File-level age is the wrong lens: only 24 Rust files (809 lines) are wholly
  older than `ab4b9cd8`, all covered by the pass below. A line-level
  `git blame` (committer-time <= that commit) finds ~51k of ~648k non-vendor
  Rust lines still pre-release; the largest are `rustos-user-abi/src/syscall.rs`,
  `compat/.../process/linux.rs` (ELF loader, 93%), `kernel_vm.rs`, `phys.rs`,
  `storage-fat`, `storage-core`, `multiboot2.rs`. ELF loader bounds/relocation
  checks, FAT BPB parsing, CMOS/deadline table and multiboot tag walk were read
  and found sound; no change there.
- Fixed: `usable_region_spans` (kernel/mm phys.rs) ignored non-`Usable` entries
  that overlap a `Usable` one, so a firmware map with ACPI/MMIO/reserved inside
  usable RAM (BIOS e820 does this) would hand those frames to the allocator.
  Spans are now split around every overlapping withheld entry, allocation-free.
  One existing fixture encoded the overlap and was made disjoint; two tests
  added. Not exercised on real firmware.
- Removed: the kernel `Framebuffer` drawing surface (`fill_rect`, `draw_pixel`,
  `DrawTarget`, dirty tiles, double-buffer switch) was unreachable (present goes
  through the DVM display publish path; the double-buffer flag was a const
  `false`). It carried a 32 KB tile map returned by value through the
  provider-install path inside the static backend. Now a four-field geometry
  struct; rect presents take `GuiDamageRect` directly; `embedded-graphics`
  dropped from `kernel-io-manager`. `build_framebuffer` no longer panics.
- Found, not fixed: `dvm_gpu_rpc::enqueue_pool_release` drops a release when the
  pending queue is full and only counts it (`dropped_pool_releases` has no
  reader, a dead-code warning); a dropped release leaves the pool export held.
  Needs an owner decision (retry vs. teardown) and a fault test.
- Validation: `cargo test -p kernel-mm --lib` (234), `-p kernel-io-manager --lib`
  (115), `cargo xtask check` exit 0. 1-vCPU stock `kvm-smoke --timeout 170`
  booted RustOS + Linux DVM and passed (control-smoke trace conformance); the
  formal pr profile was unsealed for this tree, so the boot is not formally
  verified. No PR gate, no formal run.

### Full audit of the pre-release lines (same day)

- Method: `git blame` committer-time <= `ab4b9cd8` per line (51,001 lines in 232
  Rust files outside `vendor/`), then workspace `cargo clippy` with extra
  restriction/perf lints (cast truncation, indexing, unwrap/expect, arithmetic,
  large stack arrays, undocumented unsafe, ...) filtered to those lines:
  1,572 hits. Read in full: every unwrap/expect, large-stack-array, must-use
  discard and large-by-value hit, the kernel/syscall-broker, syscalld, vfsd,
  devmgrd, procd, acpi/pci, memfd, ring, process_time and ELF-loader hit
  lines with their surrounding bounds checks. Not read line by line: the ~800
  cast/arith hits in `uiserver`, `wayclick`, `rootd`, `runtimed`, `storage-core`
  and `kernel_vm.rs` (rendering/layout arithmetic and boot paging), plus
  `tools/` and the unbuilt-on-host bins (`loaderd`, `pagerd`; `netd`/`uiserver`
  emitted lints before their host build error).
- Result: no exploitable arithmetic/slicing defect found among the read hits;
  every request-controlled length is checked against a shared ABI constant
  (e.g. procd argv/env vs loader capacities, devmgrd ioctl payload, mmap range
  ceiling). Judged sound, left unchanged.
- Fuzz: new `libs/storage-fat/tests/mutation_fuzz.rs` mutates a formatted FAT
  image (512 B and 4 KiB sectors) and runs mount, directory walk, reads, create,
  rename, remove and unmount under a 20 s hang watchdog. 60,000 mutated images
  (30,000 per geometry, `FUZZ_ITERS=30000`): no panic, no hang. Committed default
  is 1,500 per geometry (~2.5 s release).
- Second read (same day): the remaining cast/arith/index hits in `rootd` (lease
  budget, payload writers), `storage-core` (MBR/GPT/BPB, `BlockSlice`),
  `kernel_vm.rs` (MMIO window map/unmap, ELF self-relocation reads), `phys.rs`,
  `inputd`, `storaged`, `initd`, `vfsd`, `runtimed` (line editor cursor,
  spawn), `boot-random`, `keyboard-core`, `rustos-svc-runtime`, the uiserver
  wayland damage clip / partial-rect splitter / integer sqrt / shadow-mask
  cache and `wayclick` were read with their guards: no defect. The uiserver
  files with uncommitted edits (`canvas.rs`, `cursor_sprites.rs`, `build.rs`)
  were only read, never edited. Still unread: `uiserver` `canvas.rs`/`terminal.rs`
  cell arithmetic and `tools/`; nothing was reproduced at runtime beyond FAT.
- Hardened: the generic `read_unaligned::<T>` helpers in `syscalld` and the two
  ring0 Windows dispatch files used `debug_assert!` for the length precondition
  of an unsafe read; they are `assert!` now (all current callers already
  length-check, so no behavior change).
- Observed, not changed: strict GPT validation (alternate header must sit at the
  last LBA) rejects a primary-valid GPT on media larger than the image, where
  Linux accepts the primary; `rtc.rs` is the deadline registry despite the name.
- Left on disk: `build/audit-target` (clippy audit target dir, ~1 GB);
  deletion was blocked by the destructive-command hook and needs the user.

### Third pass: lines unchanged since before the scheduler overhaul (2026-12-14)

- Scope: lines last changed in `ab4b9cd8..6f629add` (`6f629add` is the parent
  of `d2f0d72c`, the start of the global-lock scheduler removal that ends at
  `f9b497cb`): 128,332 lines in 1,562 files, from `git blame -w
  --line-porcelain` (ranges in the audit scratchpad, not committed). The
  earlier ~51k lines (<= `ab4b9cd8`) are the first/second passes above.
- Method: the same extra clippy lints filtered to those lines (2,420 hits, 1,642
  of them cast/arith/index), plus a read of every comment or code path that
  still assumes the removed global scheduler lock.
- Read with their guards, no defect: ACPI MADT/MCFG/HPET/RSDP parsing
  (`hal/arch/acpi.rs`), the DVM input-ring broker drain
  (`io-manager/input/dvm_ring.rs`: `producer - consumer` is guarded by
  `cursor_generation_mismatch`), `nucleus-core/debug/deferred.rs` slot
  protocol (occupied/ready ordering), the signal-pending hint and the pending
  scheduler runtime profile, `ipc_helpers` / `vfsd` `try_into().unwrap()` sites
  (slice lengths are fixed), `idle_slot_for_cpu`. `gpu_runtime::retire_oldest`
  is a `loop` whose every arm returns (clippy `never_loop`): harmless.
- Fixed (comments only): contracts that still named the removed scheduler lock
  in `scheduler/smp.rs`, `scheduler/locality.rs` (the counters are relaxed
  atomics), `current_identity.rs` (the signal-pending hint is serialized by the
  Linux-thread leaf lock, not the scheduler lock) and `cpu_local.rs`.
- Not read: the rest of the 128k lines beyond the files above; the remaining
  cast/arith hits in `driver-domain-host`, `dvm_display.rs`, `rustos-image-admission`,
  `boot-protocol`, `pci.rs`, `pager_fault.rs`, `process_table.rs` and `tools/`
  were counted but not triaged line by line. No runtime check was run for this
  pass (comment-only edits).

## Pre-GPT-5.6 legacy-path review (2026-12-14)

- Used OpenAI's July 9, 2026 release date and the last pre-release Git
  snapshot `ab4b9cd8`; current-path history found 24 pre-release sources in
  kernel, services, libraries, tools, boot, DVM and formal code. Several
  oldest kernel/stat files are re-exports or historical markers. Followed
  live cursor-asset and `/dev` metadata paths, including files changed later.
- May cursor atlas now derives exact per-sprite nontransparent bounds during
  the build. Native release cold bounds median 1.14 ms → 9.4 µs across eight
  fresh processes; uncached steady raster median 108.2 → 110.0 µs (no win).
  Full pixel comparison covers all 61 sprites plus clamped index and fixed
  rotations; strided/cached checks also passed. No physical latency claim.
- Independent review found that the path handoff lost the trailing-slash
  directory requirement and that virtual-device metadata waited on devmgrd
  while holding the shared VFS storage gate. Both stat variants now carry
  the directory requirement through the normalized VFS request; metadata-
  only stat/open/access/chdir call sites keep tmpfs precedence and drop the
  gate before delegated `/dev` IPC. Compound mutations still have the old
  locked fallback. Full named-service receive isolation and the original
  Chrome `POLL_BATCH` post-dequeue attribution are separate, unfinished work.
- Evidence under `build/legacy-review/`. The existing storage gate passed
  both Loom and Shuttle; all 39 herd7 pairs passed, with no new atomic edge
  in this batch. The gate proof does not model a parked devmgrd peer.

## Netd receive turns and exact timeout opcode (2026-12-14)

- Scope reviewed: Linux poll/epoll stream cache and wait generation, queued
  IPC admission/receive/reply/cancellation, netd loop/packet owner, deferred
  netlink polls and blocking executors, shared TCP RX/TX state, interface
  snapshots, and scheduler wake hints. Separately read the UI GPU waiter,
  DVM display doorbell/rescan and pagerd warm worker; neither caused a proven
  netd deadline miss and those paths were not changed.
- Fixed deferred local poll deadline loss: a blocking executor may detach
  the whole batch while all receivers decide whether to block. The queue
  owner now keeps its earliest detached deadline visible under the mutex
  through reattachment. Idle (zero reservations) passes avoid both the
  atomic pass latch and queue mutex. The enroller's post-queue zero-delta
  AcqRel revision RMW closes the new fast path's publication race.
- `POLL_BATCH` settles dirty socket generations once under the socket lock
  and refreshes a route-subscribed interface snapshot at most once. Pure TCP
  or unicast netlink readiness queries no longer post packet work; actual
  stack-mutating paths still do, independently of reply and readiness wakes.
  Native release measurements in `build/service-turns`: 84.6 → 1.23 ns per
  empty receive-turn bookkeeping (four-worker aggregate throughput); TCP
  batch 2.12 → 0.86 µs at 16 entries, 8.61 → 3.00 µs at 64, 145 → 149 ns for
  one entry (duplicated-descriptor synthetic workload, not guest latency).
- Exact optional `ipc-expired-netd-op` in `build/service-turns/kvm-traced-16*`:
  all eight sampled Chrome network-thread 1 ms expiries were `POLL_BATCH`
  (`0x8006`). Calibrated guest TSC ~3.992 GHz: four samples dequeued within
  19–59 µs and still had no published reply after another ~1.0 ms; one took
  630 µs to dequeue, then no reply at observation; one lacked a dequeue
  timestamp. Two replies were present at expiry observation: one took 1.20 ms
  before dequeue and ~4 µs to publish, the other took 212 µs to dequeue and
  1.79 ms to publish. Both wake returns preceded observation by <46 µs.
  This separates some queue and post-dequeue delays; the post-dequeue interval
  still includes receive-tail scheduling, the owner turn, lock wait and
  handler work. Live `NETD_REQUEST_WORKERS` is 1, not 4 as older docs said;
  the owner can run a bounded packet turn after dequeue and before dispatch.
  Time that boundary and the state lock before changing worker topology.
  The logged cases do not demonstrate a lost caller wake or account for a
  multi-second desktop stall.
- Signed 16-vCPU offline boot at 50% configured host CPU pressure, 12 s hold:
  WebGL/PRIME passed; DOM/WebGL 54.07/66.02 callbacks/s, p95 22.3/23.8 ms.
  This boot preceded the final pure-query stack-work suppression and is not
  a matched GUI benchmark. No timeout changes and no formal PR seal.
- Final profiled 16-vCPU repeat (`kvm-final-traced-16*`, same 50%/12 s
  profile) also passed WebGL/PRIME; DOM/WebGL 56.09/58.12 callbacks/s, p95
  20.9/24.0 ms. All seven tagged Chrome expiries were again `POLL_BATCH`:
  five dequeued in 17–68 µs and still lacked replies ~0.99–1.09 ms later;
  one dequeued in 52 µs, published after 1.97 ms, and was observed 28 µs
  after wake-publisher return; one has no dequeue stamp. The DVM display
  timeout rescan found one pending submission (sequence 302), not a causal
  join to those IPC calls. The two runs do not establish better rAF cadence
  or that tail delays are fixed.
- Final stock 1-vCPU boot (`kvm-final-1*`) passed DVM network/gateway
  reachability and all 505 Chrome compatibility checks, including both
  rtnetlink dumps. This exercised actual DVM network setup, not sustained TCP
  backpressure or a matched end-to-end latency test.
- Final native: 147 netd passed (three ignored, including two microbenchmarks
  run separately), 20 profiled queued IPC tests, workspace/diff/static-cost
  and formal-contract consistency checks passed. P3 plus detached custody:
  24 Loom/Shuttle tests. All 39 herd7 pairs
  passed; new empty-gate baseline `Never`, acquire-only mutant `Sometimes`.

## Readiness and pathname-socket round trips (2026-12-14)

- Eligible level-triggered TCP `epoll` interests consume a fully ready
  ordinary data mask from the exact live stream ring, without a netd query.
  Partial/empty ring results, urgent/half-close events and edge/one-shot
  accounting stay in netd. Ordinary poll preserves its ring-empty arm/recheck
  for ordinary data but no longer derives hangup from the two half-close
  flags. The netd fallback now observes an empty ring under its state lock
  before returning the RX generation; the next byte must publish progress
  even if the client consumed the previous byte through the shared cursor.
- Poll/select/epoll share a successful console snapshot within one scan,
  keyed to session and provider publication. A scan following wait-set arm
  takes a fresh sample. This removes duplicate stdin/stdout/stderr RPCs.
- On vfsd mounts, pathname AF_UNIX bind uses the returned create identity;
  connect/addressed send uses one lookup with type and write permission on
  the same inode metadata. Failed bind cleanup checks mount/inode identity at
  the original publication; local tmpfs does not call vfsd. Short paths use
  compact request frames; replies have no stat payload. The umask was already
  a kernel snapshot, not a syscall-policy RPC.
- Evidence under `build/ipc-roundtrip/`: workspace/diff/static-cost checks
  passed; 696 kernel-compat, 176 ABI, 316 vfsd and 146 netd tests passed (one
  netd test ignored); 18 P3 Loom/Shuttle checks passed. A final wire-only
  guard preserves padded legacy delegated MKNOD replies (arg3 is their cwd
  identity); standalone ABI suite passed after that guard.
- Signed 1-vCPU Chrome compatibility smoke passed (505 checks, including
  kernel-tmpfs pathname AF_UNIX and relative umask), and the same binaries
  passed the offline 16-vCPU Chrome WebGL2/PRIME smoke at 50% configured host
  pressure with an 8 s hold. These boots preceded only the legacy MKNOD wire
  guard. This 16-vCPU run logged a DOM sample at 54.69 callbacks/s (p95 22 ms),
  no complete WebGL cadence sample, and four sampled Chrome network-thread
  netd expiries. Not a matched benchmark, not a TCP backpressure test or a
  guest test of the remote socket opcodes, and not a PR seal. No timeout
  lengths changed; remaining stalls still need exact opcode/phase attribution.

## Chrome IPC phase attribution and Ring 3 wake coverage (2026-12-14)

- Fixed the TCP stream-ring readiness contract: netd now claims an armed
  writer notification on any positive drain/close, matching compat's
  positive-space `POLLOUT`. The 64 KiB batching threshold previously let a
  ready writer sleep waiting for unrelated future progress. `stream_wait.rs`
  is shared by the actual peers. The former threshold is killed by the
  one-byte implementation regression. The signed 1-vCPU DVM network/ICMP
  gateway smoke passed; it is not a TCP backpressure or throughput benchmark.
- Source-based Loom/Shuttle closes the stream-ring arm/recheck and small
  TX-progress gaps, and now directly exercises inputd's reader/ingress
  handoff and devmgrd's work/teardown/close queue. Four new RC11 pairs cover
  netd stack work, VFS snapshot readiness, rootd pressure snapshots and
  storaged cache-proof generation. All 38 herd pairs passed; each new
  baseline Never and its weakened mutant Sometimes. The model suites ran
  40 relevant netd/rootd/VFS/storaged cases plus 6 inputd/devmgrd cases;
  workspace check, 693 compat tests, 145 netd tests (one pre-existing ignored),
  175 ABI tests, and 65 inputd/devmgrd tests passed. Coverage and exclusions:
  `docs/ai/ring-proofs.md` (no artificial herd rows for std mutex predicates).
- `RUSTOS_IPC_PHASE_PROFILE=true` samples exact queued-message stage stamps
  before expiry cancellation: enqueue, receive, reply, wake-publisher
  return, and caller expiry observation. Stock builds have no additional
  fields or clock reads. A separate page rAF watchdog logs when JavaScript
  timers progress without any animation callback; neither a wake return
  nor a timer proves hardware presentation.
- `build/serv-wake/kvm-chrome-trace-16*.log`: signed 16-vCPU Chrome/GPU
  acceptance at 50% host pressure passed; DOM/WebGL 55.3/54.8 callbacks/s,
  p95 20.2/23.3 ms, no severe jank reproduced. Chrome PID 160/TID 186's
  eight sampled queued netd expiries had been received but had not published
  a reply. Seven enqueue-to-receive intervals were below 419k TSC cycles
  (~105 us); one was ~3.68M (~922 us), at ~3.99 GHz measured by ipcbench.
  The first seven implicate work/scheduling after dequeue for those samples,
  not the caller's post-reply wake. This offline run does not identify the
  exact operation or cause of the prior long WebGL stall, and the TCP wake
  fix is not claimed to fix those IPC calls. DVM display recovered one
  submission at a backup scan (`sequence=292`); the exact lost/coalesced
  notification stage remains unproven.
- On the final service-owner build, signed 1-vCPU `--app-dmabuf-probe
  --exercise-input` proved forged-fd refusal, presentation, release and
  4096-byte app backing; input-ring counters drained 4235/4235. The overall
  smoke still timed out because `uiserver: gpu-compositor active contract=3`
  was absent. The CPU snapshot was partial (no guest monitor socket). This
  is partial integration evidence, not a positive smoke or PR seal.

## Chrome steady-state cadence and wait-path triage (2026-12-14)

- `apps/chrome/gpu-probe.html` now also runs short animated DOM and WebGL
  callback windows after the fenced pixel check. The same page accepts
  `?cadence` for a native control; `--expect 'rustos-chrome-cadence: complete'`
  gates the KVM measurement without changing normal desktop launches.
- Host Wayland (120 Hz, Chrome 156, Radeon 780M) measured 119.4/119.9 DOM/WebGL
  callbacks/s, p95 8.4 ms for both. Signed 16-vCPU offline RustOS measured
  53.7/69.0 callbacks/s, p95 21.6/21.6 ms; the DVM counted roughly 53–55
  desktop flips/s during sustained DOM motion and 62–64 during much of the
  WebGL phase. JavaScript submission p95 was 0.10 ms on both. These are
  different display cadences/browser builds and different graphics paths;
  callback cadence is not input-to-photon. This light probe did not
  reproduce the interactive severe stalls.
- Fixed the GPU RPC sleep's inconsistent IRQ predicates: a changed epoch
  used to cancel the inner scheduler arm repeatedly while the unchanged
  outer predicate spun to its 20 ms fallback. It now ends that slice and
  revalidates the exact ticket/generation on a fresh epoch; no ordering or
  timeout was weakened. Native 15 tests, Loom/Shuttle 16 tests, herd7 34
  pairs, and another signed 16-vCPU WebGL/PRIME boot passed. Callback
  cadence after the fix was 53.8/62.2 FPS, not a demonstrated improvement.
- Wayland socket readiness already blocks on the backend epoll descriptor;
  UI pointer/frame pacing is separate. GPU render-fd contention still has
  a 1 ms poll; RustOS GPU completion and DVM app-GPU UIO intake retain
  20/50 ms recovery timers. The **separate** DVM display relay's 20 ms
  rescan actually recovered pending frames without an observed doorbell
  in the baseline (3), IRQ-fix (1), and diagnostic retry (1) boots. That
  proves use of the fallback, not how long each frame waited or where the
  notification was lost/coalesced. Fenced `EXECBUFFER` still serializes
  shadow upload, GPU completion and readback for data custody.
- The old TETR.IO log shows repeated Chrome-cohort reply deadlines, netd
  receiver-wake refusal and procd round trips of 12–17 ms in interactive
  windows; it does not establish a lost wake for a particular frame. New
  rate-bounded `ipc-reply-expiry-{endpoint,state}` samples observe exact
  reply custody before cancel and can be joined to the existing timeout
  marker by reply token. Chrome PID 160/TID 186 hit two 1 ms `netd`
  deadlines at ~5.4 s in `kvm-ipc-diag-16-debugcon.log`: `0xb01cb` already
  had a response (`0x7`) at observation; `0xb01d2` had none (`0x1`) and the
  service's late reply was rejected against that exact token. This identifies
  different failure phases, not a proven wake loss. The diagnostic boot
  subsequently hit UI GPU-completion timeouts, a VMA fault on the UI restart,
  and TLB ACK watchdog/nested panic. Its DVM relay reported SIGXCPU before
  its first normal frame while independent GPU health continued. On retry
  the display was ready and DOM completed (53.1 callbacks/s), but WebGL
  stopped reporting progress and the 72 s run failed. DVM display counted
  only 17 flips over one 33.326 s window; sampled `netd` replies after the
  phase change still missed deadlines. No causal join has been made and
  the failure CPU snapshot was partial (missing monitor socket). The next
  live test should link exact request publication / receive / reply / wake
  to frame sequence, Wayland commit and present completion. See
  `build/chrome-cadence/` and `docs/ai/performance/ring3-ipc-audit.md`.

## Chrome zygote fork ENOMEM and debugcon noise (2026-12-14)

- `build/chrome-zygote-exit/rustos-debugcon.log:3163` records stage-1 fork
  ENOMEM and 578,381 free pages (~2.2 GiB). Zygote PID 185 subsequently died
  with SIGTRAP and its socket stopped responding; Chrome's main process exited
  0 about two minutes later. The old error did not preserve the failing
  allocation class. No DVM OOM preceded the browser exit.
- The COW ledger now replenishes its formerly boot-only record pool outside
  fork locks with stable, bounded blocks; quota, COW capacity, heap metadata
  and physical frames are distinguished. The fork journal reserves small
  blocks and immutable alias cloning no longer allocates full-run vectors.
  See `fork-cow-contract.md` for the lifetime and failure contract and web
  references. This does not infer the original failing allocation class.
- Suppress routine allocator and anonymous-fault progress on ordinary
  debugcon (kept in history and opt-in boot trace); remove normal surface
  teardown traces and gate periodic detailed UI samples on its profile.
  Preserve terminal errors, `linux-fork-stage`, and acceptance heartbeats.
- `build/fork-memory/`: 1,423 host tests passed; all 4 new Loom/Shuttle
  and 7 existing ledger Loom tests passed, plus all 34 herd pairs. New
  baseline Never, weakened CAS Sometimes. No swap, fork-advice inheritance
  or new VM overcommit policy implemented. Kernel heap OOM can still panic
  on existing infallible allocations, including `execution_lifetime::Owner::new`;
  the new journal and refill use only fallible reservations.
- The pre-retry 16-vCPU combined run reproduced two different transient
  failures (`kvm-stress-chrome-16-debugcon.log`): stage 9 parent VMA hold
  (`Unstable`) and stage 2 child VMA publication (`Unstable`, low byte 5).
  Chrome main received fork ENOMEM during Crashpad startup and trapped. Both
  stages now retry contention outside their locks; child staging has one
  deadline and reuses the same ticket/template. A second combined boot
  failed loading `libdl.so.2` after Chrome's own VMA publications timed out
  waiting for a stale slot (`kvm-retry-stress-16-debugcon.log`). That exposed
  the lifetime defect: the post-registration `snapshot()?` could return
  without decrementing the installer count. The guard now owns the count
  before that fallible read; native and modeled witnesses force the error
  and require old-slot withdrawal and reuse. No memory order was relaxed.
- After the guard fix, signed 16-vCPU combined Chrome + procstress passed:
  50,407 map iterations, 1,991 successful forks, zero fork refusals, no
  pager-admission failure or fork-stage record, exact WebGL readback and
  occlusion queries, PRIME scanout, and a 15 s hold without guest failure
  (`build/fork-memory/kvm-guard-stress-16*.log`). Chrome launched after the
  stress summary in that boot: this checks post-stress reuse, not sustained
  simultaneous browser/stress load. The native pager suite (35 tests), all
  10 pager-slot Loom/Shuttle cases, and all 34 herd pairs passed. The
  implementation mutant that reintroduces the installer leak fails at
  withdrawal with `Unstable`; all six selected mutants were killed. To
  exercise the runner, stale GPU/job-policy/MMIO witness anchors were
  repaired and ignored Linux `out-sim` artifacts excluded from its mirror
  after rsync hit quota. Default debugcon retained 31 UI heartbeats without
  the sampled allocator or anonymous-fault progress records.
- The 1-vCPU Chrome-only control passed WebGL/PRIME and the 15 s hold. The
  combined rerun had 111,787 map iterations, 1,404 forks, zero refusals and
  no VMA admission failure, but Chrome never launched (`ETIMEDOUT`). The
  1-vCPU stress-only run (base profile) had 118,506 map iterations and
  1,316 forks without refusals, but also missed UI acceptance. Both
  stress boots left published IPC requests pending at rootd endpoint
  `0x10001` (registered to PID 6) with no parked receiver for seconds after
  stress ended. No such prolonged waits were reported in either passing
  Chrome boot. The CPU snapshot was partial (no guest monitor socket), so
  rootd's stalled phase is unknown. See the `kvm-guard-*-1*.log` artifacts.
  Not a live TETR.IO crash replay, capacity soak, or PR seal.

## App GPU DVM black screen: Linux OOM (2026-12-14)

- In `build/dvm-display-oom/linux-dvm-serial.log` the 1 GiB Linux DVM had
  934,512 KiB of shmem and ~6.4 MiB free at 307 s. While the app GPU RPC worker
  was allocating, Linux killed `rustos-dvm-disp` (PID 253). Its independent
  GPU health loop still responded; that was not evidence of desktop scanout.
  Chrome's preceding render `ENOMEM` and restarts are in the saved debugcon.
- Normal KVM app GPU RPC now defaults to 2 GiB of DVM RAM (base remains
  1 GiB); `KVM_DVM_MEMORY_MIB` explicitly overrides the normal profile. A
  4096 MiB trial found the signed DVM's fixed 4 GiB display aperture could
  not bind above the PCI gap; the display profile now refuses RAM above
  3072 MiB before boot. The selected size is reused on DVM restart. The
  simulator retains its modeled node-0 geometry. Interactive and smoke
  display health no longer accept a stale
  `ready` after Linux logs a definitive OOM kill.
- Host tests (499 passed, two pre-existing ignored) and signed-image 1-vCPU
  Chrome smoke (2 GiB default and explicit 3 GiB) passed; a 4 GiB display
  override is rejected in a dry run. The 16-vCPU local 4K loop reached 7,962 presented
  video frames at 320 s with no Linux OOM (past the baseline 307 s), and its
  final scanout check exited 0. This is a resource/scanout control, not a
  YouTube replay or formal seal.
  No DVM package or Linux source was changed. The OOM dump identifies the
  victim and pressure, but does not attribute all retained GEM/PRIME bytes to
  particular clients. A byte budget across live DVM objects and a protected
  display reserve remain separate from this sizing fix.

## Chrome GPU A2: DVM-owned memory pool window, S1-S5 (2026-12-13)

Design: `docs/ai/chrome-gpu-amdgpu-tunnel-design.md`, `chrome-gpu-a0v-pool-window.md`
(section 8 has the Genode/ChromeOS findings that changed the design).

- **Done (host-tested only):** S1 protocol + pure extent validator
  (`libs/driver-domain-protocol/src/gpu_pool.rs`, `gpu_rpc.rs`); S2 Ring0 lease
  state machine (`kernel/ps/src/user/pool_lease.rs`, process-state hold,
  `dvm_gpu_rpc.rs` quiescent/unshare queue, `unmap_user_range` shared with
  munmap, forced revoke `unmap_pool_holder`, pump in housekeeping and render
  ioctl); S4 `amdgpu_render.rs` (`GEM_CREATE/MMAP/CLOSE`, sim ioctl forwarding
  under `POOL_SIM`) and `RenderNode::Amdgpu`.
- **Delegated:** S3 (DVM share module, sim driver, worker ops, kernel fragment,
  `driver-domains/linux/**`), S5 (probe app + xtask lane), Loom/Shuttle proof of
  the lease CAS protocol. Read their results from the files; do not trust a
  claim without the diff.
- **Disconnected / unverified:** no RustOS lane has booted (only the S0 CH+DVM-kernel boot). S0 is DONE (CH v55 boots the DVM kernel with a NUMA node-1 file zone; the same
  file opened as `--pmem` by a second CH booted too) but data coherence between
  the two VMs and RustOS's `has_exact_range` on it are unverified. No real amdgpu, no S6 KVM run, no
  4-vCPU TLB-synchronous revoke evidence. `GEM_CREATE` is billed against the
  render grant, not yet the Job. WB mappings only; no WC/USWC. CS/submission is
  not designed (needs per-argument deep copy). A provider generation change is
  detected only by `pump()`, so a pool revoke waits for the next housekeeping or
  render ioctl tick.
- **Validation run 2026-12-13 (host only):** `cargo xtask check` ok; `cargo test`
  kernel-ps 1343, kernel-io-manager 114, kernel-compat 686, driver-domain-protocol
  64, xtask 497 all ok; `formal/check-ring-proofs.py` ok; new Loom+Shuttle
  `gpu_pool` proofs 4/4 ok (mutation controls: reclaim condition, admit-after-revoke,
  barrier all fail the proof; Relaxed `fetch_or` is not distinguishable because
  revoke runs under the pool lock); `cargo xtask formal-contracts check/test` ok
  after regenerating `docs/ai/formal-contracts.generated.md`; bash -n on DVM scripts.
- **PRE-EXISTING failure, not fixed:** `bash formal/selftest.sh` fails in
  `formal/check-zero-trust-subsystems.sh`: `kernel/io-manager/src/io/dvm_gpu_rpc.rs`
  (untracked file from earlier work, no row) has no zero-trust registry row, and there
  is no TLC model/flow for the gpu-rpc ingress. Fixing needs a real
  model + `system-flows.tsv` flow + source-conformance witness, so `verify-all.sh
  --profile pr` will not pass until that exists.
- **Not run:** `formal/verify-all.sh --profile pr`, `build-dvm`/`verify-dvm` (DVM
  image rebuild incl. share/sim modules), any kvm-smoke. Cmdline contract is
  `rustos_gpu_pool_window=0x<RustOS gpa>,0x<bytes>` (worker derives node and dvm_gpa).
- **Known risk to check first:** `pump()` runs in `housekeeping_once`
  (documented as non-blocking); it takes the pool leaf lock, process-state
  locks via `unmap_user_range`, and may map PCI MMIO once per generation.

## Native DRM prerequisites: GPU fence credit and app aperture (2026-12-13)

- This batch does not advertise native DRM. The common render node remains
  virtio-only. Virtual KVM keeps both app virgl and separate display virtio;
  never remove either on the strength of the physical-only cutover plan.
- RustOS reserves scoreboard credit and DVM reserves watcher credit before
  submit. A late abandoned reply cannot grant a reused slot; the request heap
  stays owned until its exact reply. The DVM worker no longer blocks on an
  already-issued ioctl when its watcher is full. Concurrent waiters no
  longer overwrite one global task ID. Exact generation/ticket validation
  rejects an old success after provider withdrawal. App-facing virtio still
  waits for real completion and shadow copy before delivering a sync_file.
- App aperture installation now requires exact modern virtio-pmem config
  start/length plus the no-allocator-alias check. The atlas device alone is
  insufficient. The G0 worker waits for destination-ready before checking
  source-ready; receipt of two DMA-BUF fds alone does not order the pixel
  writes. No PCI access is added to the broker/mmap hot path.
- Evidence in `build/native-drm-boundary/`: 795 compat/io-manager host tests,
  five WayClick tests, 14 focused Loom/Shuttle tests, 14 previous UI, device
  buffer and local close witnesses rerun, 31 herd7 baseline/mutant pairs,
  C retirement witness, source contracts and 23 cost-check scopes passed.
  Signed DVM `verify-dvm` and two signed 1-vCPU boots passed: G0 CPU exact
  4 KiB cross-VM copy with both exports retired, and offline Chrome eight
  fenced WebGL2 readbacks plus exact PRIME scanout (virtgpu 11/11).
  Physical `--check` refused a host-owned `amdgpu` at `65:00.0`; no host
  mutation. Ordinary G0 CPU/virtio evidence is not physical DMA qualification.
- Unimplemented: typed `amdgpu` GEM/VA/CS/syncobj translation and Mesa
  discovery; general native shared BO/PRIME lifetime (also needs physical
  writable DMA and correct caching); app-facing asynchronous fences and
  compositor import/present on the physical provider. Next hardware gate:
  cold-boot `--physical-gpu` + `--app-dmabuf-probe`, then native rendering
  and scanout under distinct acceptance. Transport epoch replacement and
  compositor restart are separate unresolved lifecycle contracts.

## Application render-node entry unification (2026-12-13)

- Operator clarified the deletion boundary: keep Cloud Hypervisor's virtio/
  virgl application backend for virtual KVM, as well as separate KVM display
  virtio. Remove redundant Ring0 entry paths, not either working backend.
- `kernel/compat/src/user/sysops/render_node.rs` now owns app node admission,
  lease binding to a VFS description, fd selection, and backend dispatch. The
  `VFS_DEVICE_ACCESS_DRM_RENDER` wire value remains `0x0105`. Virtio no longer
  classifies/re-looks up fds or attaches grants itself. `ioctl` pins the exact
  description before the sleepable call; mmap uses the same typed resolution
  in the mapping transaction instead of a separate virtgpu lookup and broker.
  Duplicate device-state install is refused even for the same Rust type.
- Host tests for kernel-compat, kernel-ps and vfsd passed (2,329). Tests cover
  unadmitted and path-only fds, exclusion of the KMS route, duplicate admission,
  and exact description retention across fd replacement. The 23-scope cost
  check, performance source contracts, and final signed 1-vCPU KVM passed:
  11 virtgpu checks, 8 fenced Chrome WebGL2 frames and exact PRIME scanout.
  No new atomic protocol or native DRM advertisement was added. Logs:
  `build/render-node-unification/`.

## Native GPU backing: revoke replay (2026-12-13)

- GPT-6.1 Terra High independently confirmed that the fixed DVM app exporter
  could acknowledge a newer exact revoke while its old DMA-BUF still had live
  CPU/GPU references. A RustOS transport-epoch retry could turn that premature
  ACK into permission to scrub and reuse the range.
- The Linux exporter now closes the relay FD once, retargets only the deferred
  ACK on a replay, and replies on final `dma_buf` release only if the sequence
  still belongs to the mailbox. A nonmatching but overlapping revoke fails
  closed. The host C witness (also wired into CI) exercises both replay before
  last put and old release after a newer ACK. A mutant removing the sequence
  comparison failed. Signed display rebuild, `verify-dvm`, and 1-vCPU
  `--app-dmabuf-probe` passed (CPU copy, both exports retired); the KVM run
  does not inject the replay interleaving. Logs: `build/native-gpu-cutover/`.
  This live fixed-aperture correction does not implement native GEM mapping
  or native app submissions.
- The current host still owns the AMD device (`amdgpu`), lacks `/dev/iommu`
  and `/dev/vfio/devices`, and was not modified. The physical-DVM native
  backing/submit/scanout gate remains blocked. Do not represent the still-live
  app virgl path as retired or the display-only virtio path as its replacement.

## Native GPU cutover preparation (2026-12-13)

- Operator requested native DRM rendering with the GPU owned by Linux DVM,
  followed by deletion of the virtio application path. GPT-6.1 Terra High
  review separated general native BO custody from the existing physical
  scanout and fixed app aperture. The researcher tool allowlist reported a
  launch error, but its retained local-source route/ABI report was recovered.
  The implementation agent confirmed AMD Buildroot Mesa ingredients; Mesa
  Iris 26.1.2 lacked libclc/mesa_clc and SPIR-V build prerequisites. It left no
  speculative native bundle or launcher change.
- Found a real flaw before running VFIO: host AMD BAR-independent GTT
  DMA-BUFs with 32×32/pitch 128 LINEAR failed EGL import (`0x3003`). With
  64×16/pitch 256, the physical worker's native EGL sync_file path copied
  both ways and verified all 8192 bytes in a same-kernel reference. Changed
  the paired Rust/DVM probe geometry and required positive sync_file status
  before physical copy and independently matched retirement; do not count
  virtual or same-kernel evidence as a physical DVM result. Signed DVM
  verification and both 1-vCPU controls (CPU, virtio-staged) passed, along
  with 10 xtask and 5 WayClick host tests. A previous CPU run lost the
  redundant per-allocation client log despite exact byte/retirement evidence;
  the gate now requires the kernel grant and final independent Wayland proof
  rather than the extra diagnostic. Evidence is in `build/native-gpu-cutover/`;
  see [G0](chrome-gpu-g0-evidence.md).
- Current `0000:65:00.0` is owned by the host amdgpu. `/dev/iommu` was absent
  and no Intel GPU was present. No binding, reset, or host reboot was done.
  Next run the existing physical G0 mode in the approved cold-boot topology.
  Native app DRM marshalling, general cross-VM shared BOs, app-facing pending
  fences, and native Chrome scanout are still disconnected. Keep working
  virtio app rendering until native cutover has this evidence.

## OS-wide static cost check (2026-12-13)

- Added `cargo xtask cost-check`, Rust AST inventories and reviewed ceilings
  for 23 scheduler/IPC/MM/VFS/storage/network/input/virtgpu/NT boundaries.
  JSON includes source SHA-256, call sites, opaque/unknown calls, and copy
  size expressions. CI and `dev-plan` route the check; it measures no timing.
  See [owner contract](performance/static-cost.md) and
  `build/cost-check.5SpsCa/` for before/after inventories and logs.
- NT IOCP packet queues now live in their exact port object. The prior enqueue,
  dequeue, and depth source each had two collection-scan sites under the global
  queue lock; the corresponding port-local methods have zero and one local
  acquisition. The existing waiter scan remains independent; FIFO restoration
  also handles IO_STATUS_BLOCK copyout failure.
- Immutable write upgrades retain per-page claims, copies, and a single
  publication/shootdown, but draw fresh frames in up-to-64-page batches. A
  full-refill 65-page case is 65 → 2 allocator calls; no throughput claim.
- Virtgpu EXECBUFFER now reuses a bounded scratch high-water mark across all
  mapped BOs and both directions. No clearing/zeroing every transport chunk;
  only new scratch bytes are initialized. Exact RPC length checks, fencing,
  and shadow copyback are unchanged. Explicit transfers now share the
  checked chunk path and no longer allocate a chunk-order vector. The probe
  requires an exact upload/download round trip spanning a full slot plus a
  short tail; order differs by direction as before. Baseline diffs in both
  follow-up rounds are limited to the changed/new GPU scopes.
- Cost-check passed against the reviewed candidate. Isolated copies with a
  reintroduced IOCP scan, scalar MM frame draw, or GPU scratch reset failed
  the real gate. Workspace check, 2,721 host tests (2 ignored), and the signed
  1-vCPU MM witness passed. The transfer follow-up passed 11 focused virtgpu
  host tests and 5 `xtask` probe tests; the signed guest emitted `virtgpu:
  PASS (11 checks, 0 failures)` and the Chrome fenced WebGL2/PRIME evidence.
- The existing scheduler performance source check still named the deleted
  `publish` call. It now checks that the Blocked owner claim precedes exact
  wait retirement along both live `publish_clearing` paths. Source checks
  pass; initiating the matching mutation run exposed eight stale registry
  anchors from the same previous refactor. They are updated to the active
  wait protocol. Complete registry preflight passed (1,895 rows), and the
  focused run killed all eight updated mutants. No scheduler implementation
  modified in this batch.
- Cross-process timing, Linux comparison and unreviewed paths are outside
  this evidence.

## Accelerated Chrome first frame — follow-up (2026-12-13)

- Fence facade replaced by a real completed `sync_file` handle; the native
  guest probe passed all 10 checks (including SCM_RIGHTS, query/merge and GPU
  input-fence reuse). Chrome then acked configure, attached and committed a
  `1648×1164` PRIME buffer, unlike the pre-fix trace. No software compositing
  flag remains.
- Two independent presentation defects: `GPU_SUBMIT_EXT` was absent from
  several ioctl routing tables (shared ABI classification now owns that list),
  and `DvmGpuAtlasSubmit::matches_batch` rejected every multi-source envelope
  even after the kernel had validated each PRIME hold. Admission now checks
  the atlas binding and length without requiring the atlas to be the only source.
- Crash/restart is a separate failure: `uiserver` exited with EINVAL on the
  extended submit; its replacement began at submit/acquire/content 1 in the
  same epoch while the DVM expected 5 (`/tmp/rustos-chrome-route-smp-{debugcon,dvm}.log`).
  Do not weaken the DVM timeline check. A real restart handshake must drain
  old slots/holds and coordinate a new context epoch and first full snapshot.
- 1-vCPU `kvm-smoke --chrome-gpu-launch-probe` exited 0: eight fenced virgl
  draws with exact WebGL2 readback, external PRIME draw and matching final
  canvas pixels at DVM scanout (`/tmp/rustos-chrome-atlas-kvm.log`,
  `/tmp/rustos-chrome-offline-scanout.png`). A final run against the rebuilt,
  signed DVM and the post-capture relay check also exited 0
  (`/tmp/rustos-chrome-final-offline.log`). Workspace check and 1,224 host
  tests passed (2 ignored); the existing fence/UI concurrency evidence is
  recorded below. The final routing and envelope changes add no atomics.
- F5-equivalent `kvm-run`, 16 vCPUs, 6 GiB, stock Chrome launcher, DVM GPU RPC
  and networking, private disk: Chrome opened YouTube with PRIME submission
  and external DVM draw sequence 24. Captured actual Chrome scanout and
  fullscreen playback (YouTube `LXb3EKWsInQ`) in
  `/tmp/rustos-f5-{chrome,youtube-full}.png`. Harness printed interactive
  acceptance; the outer deadline ended the session (124). Fullscreen relay
  samples 26–32 gave 76 flips over 7.486 s (10.15/s) with 2.58 ms mean GPU
  render time. A second run of the same clip completed 232 flips over
  4.021 s (57.7/s), then the relay stopped at `gpu-frame-present-fences`,
  `ETIMEDOUT`; see `/tmp/rustos-chrome-f5-fence-timeout-dvm.log`.
  The relay now logs which of render fence, KMS out-fence, and flip event
  were pending, without relaxing its deadline. A third run reproduced
  `sequence=612 errno=110 render_fence=0 out_fence=0 flip_event=0`
  (`/tmp/rustos-chrome-f5-present-timeout-detail-dvm.log`): the relay had not
  observed render completion, not merely a late flip notification. These
  trials captured live scanout. `handle_screendump()` reads GPU pixels in
  the Cloud Hypervisor virtio-gpu device loop, so do not sample scanout
  during a throughput measurement. With capture deferred until playback was
  paused, a subsequent 16-vCPU F5-equivalent run exited 0 and completed 710
  flips over 15.140 s (46.9/s, 1.96 ms mean GPU render time) without a relay
  timeout. YouTube selected **854×480 at 60 Hz** and reported 2 dropped of
  465 (`/tmp/rustos-f5-480p60-stats-detail.png`, `/tmp/rustos-f5-480p60-dvm.log`).
- Forced **2560×1440 at 60 Hz** on the same clip, with 2× HiDPI and no
  scanout capture during playback. This F5-equivalent run exited 0, with
  527 flips over 15.349 s (**34.3/s**, 2.47 ms mean GPU render time). YouTube
  reported **415 dropped of 925** (44.9%, about 33 displayed video frames/s
  over 15.36 s of playback), VP9, and 13.27 s buffered when paused. Evidence:
  `/tmp/rustos-f5-1440p60-{stats-detail.png,dvm.log,debugcon.log}`. The first
  window is fixed, but stable 60 FPS and a like-for-like improvement over
  the reported 20–24 FPS are not established. Next distinguish Chrome's
  video-decode/frame production from render RPC wait and shadow copy time;
  the final DVM draw averaged only 2.47 ms in this sample.
- A separate 16-vCPU offline boot failed before display readiness on a TLB
  acknowledgement watchdog, distinct from the GPU refusal
  (`/tmp/rustos-chrome-atlas-16-debugcon.log`, `tlb-ack-liveness-timeout`).
  Neither interactive SMP nor that offline attempt had a current formal seal.

## Chrome starts but is not visible in F5 (2026-12-13)

- User's 16-vCPU run: `build/kvm/rustos-debugcon.log` shows successful
  `/apps/chrome/chrome` launch (PID 162) and YouTube JS executing. The second
  launch (PID 373) forwards to the existing instance and exits 0. The first
  Wayland PRIME import was admitted (`1648x1164`, pitch `6592`), but
  `build/kvm/linux-dvm-serial.log` has no `virgl-dmabuf draw submitted` marker;
  the compositor still presents other frames. This is not an executable
  snapshot/read timeout, and the precise first-frame blocker is not proven.
- Fixed a confirmed CPU-pixel-only Wayland gate: committed PRIME buffers
  without a CPU snapshot now count for frame-callback scheduling, output
  entry, and activation. A host Wayland-wire test imports and commits PRIME
  and checks callback delivery. No KVM restart; verify the fix and whether
  the external draw appears on the next user F5 run.
- Retest at 02:04 KST still displayed only the desktop (live DVM screendump).
  `rustos-debugcon.log:1207` admitted the first PRIME import; line 1295 is
  Chrome renderer PID 261's `TransferBuffer::Initialize() failed`. Chromium's
  client path allocates/maps/duplicates a shared memory region before it can
  register a transfer buffer, not a DRM VRAM allocation. The specific syscall
  or first-window blocker is still unproven. No DVM external draw or DRM error
  was present. Added bounded PRIME attach, commit/refusal and display ioctl
  accepted/rejected diagnostics for the next F5; no boot default changed.
- Retest at 02:09 KST: the built `uiserver.elf` contains those diagnostics.
  `rustos-debugcon.log:1187` records import, but no PRIME attach, commit or
  submit follows; no external draw or repeat of `TransferBuffer::Initialize`
  is visible in this boot. The first missing stage is before attach, not a
  demonstrated DVM render failure. Added bounded initial xdg configure/ack
  markers for the next boot.
- Fixed two adjacent, confirmed Wayland defects: callback work no longer
  requires drawable geometry before the first buffer, and the readiness
  thread now uses `poll` to observe the backend epoll fd rather than consuming
  a backend event with `epoll_wait`. Native wire callback and one-shot epoll
  regressions passed (417 uiserver tests); 10 UI Loom/Shuttle witnesses and
  all 28 herd7 baseline/mutant pairs passed, including the new RC11 readiness
  edge → wake epoch publication check. `cargo xtask check` passed. The old
  scheduler transition wake anchor was updated to the existing typed
  `publish_clearing` path so the herd preflight checks the live call.
  No new KVM run; whether these changes unblock Chrome remains unverified.
- User retest at 02:25 KST: WayClick sent/acked serial 1. Chrome's toplevel
  surface 3 was sent serial 18 (`rustos-debugcon.log:1183`) but never acked;
  its first PRIME import follows at line 1199, again with no attach, commit
  or external draw. Chromium can defer the ack until its frame sequence
  advances, so no ack alone does not prove the configure was lost. Enabled
  `WAYLAND_DEBUG=client` only in the ignored local Chrome package for the
  next launch; check receipt of `xdg_surface.configure(18)` (or the current
  serial), then whether the client emits `ack_configure`/`wl_surface.attach`.
  Remove the client trace flag once captured; no RustOS or DVM code changed.
- Client-wire retest at 02:28 KST: Chrome *received* configures 12, 13 and 14
  at 792×540 (`rustos-debugcon.log:1297–1306`); `create_immed(wl_buffer#36,
  1648, 1164, …)` was sent and admitted at lines 1335–1337. No `ack_configure`
  or `wl_surface.attach` followed, while Chrome was still processing YouTube
  and sent `set_title` at line 1354. This rules out lost initial configure
  and server-side import rejection for this run. Chromium 157 creates the
  Wayland buffer from `CreateDmabufBasedBuffer` independently of the frame's
  `CommitOverlays`; import is not evidence of a first submitted frame.
  No repeated `TransferBuffer` failure or DVM DRM error. Removed the local
  wire trace flag; added bounded kernel render ioctl failure and EXECBUFFER
  fence diagnostics. The specific pre-attach stall remains unproven. Do not
  change F5 defaults just to hide a missing GPU frame.
- User retest at 02:34: Chrome GPU PID 211 returned two EXECBUFFER fences
  after genuine successful DVM completion (tickets 168 and 222); no traced
  render ioctl failure or in-fence rejection. Wayland accepted the first
  PRIME import between them, but no attach followed. This confirms fence
  publication, not that Chromium observed/used the fd correctly. For one
  controlled A/B, added `--disable-gpu-compositing` only to the ignored
  local Chrome manifest; Chromium 157's software Wayland canvas uses SHM.
  F5, DVM GPU RPC, networking, and other apps remain unchanged. Verify
  whether the next Chrome launch maps a window, then remove the temporary
  flag before claiming accelerated presentation. No KVM run by the agent.
- A/B confirmed at 02:37: the user saw Chrome open with only its GPU
  compositor disabled. `rustos-debugcon.log:1069` still shows RPC enabled,
  and surface 3 now acknowledges configure (`:1191`). Keep the ignored
  local workaround for usability; this isolates the accelerated first-frame
  path but does not locate the stall within it. A host Linux probe confirmed
  a completed eventfd is poll-readable but returns `ENOTTY` for
  `SYNC_IOC_FILE_INFO`. The compat out-fence ABI is therefore incomplete;
  the Chrome trace has not yet shown that a sync-file ioctl or fence wait
  caused this specific stall. No production code or boot default changed.

## Chrome fullscreen: HiDPI atlas and virgl PRIME composition (2026-12-13)

- Resumed agy session `c49f919e-1d69-4d86-a877-3f809dd9e92d`, which ended
  on quota exhaustion. Its active task was the fullscreen playback path,
  not the earlier opt-in F5 setup. The single F5 profile rebuilds with GPU RPC
  and DVM networking enabled; Chrome's existing `--no-sandbox` is unchanged.
- HiDPI atlas geometry accommodates the desktop and a maximized client, and
  XRGB opacity no longer scans pixels. PRIME frames now pass through the
  generation-bound `VirtgpuPrime` fd, Wayland, `DISPLAY_IOCTL_GPU_SUBMIT_EXT`,
  and the DVM EGL image path without copying their pixels into the atlas.
  A decorated window can reuse unchanged geometry between video frames.
- Fixed same-file GEM import identity/close and failed-copyout rollback, late
  abandoned-export release, kernel validation of the imported image layout,
  and shared `wl_buffer` custody across attachments and in-flight slots, even
  after surface destruction. A PRIME scene that exceeds batch or atlas capacity
  keeps the previous frame rather than silently omitting the GPU-only layers.
- Host suites: 3,236 tests passed (3 ignored); the focused GPU-RPC/scheduler
  Loom/Shuttle suites, `cargo xtask check`, formal contract/registry checks,
  and the signed DVM display rebuild and verification passed. F5/KVM was
  intentionally not run per the user's instruction. Real Chrome PRIME
  presentation and fullscreen frame-rate improvement still need the interactive
  acceptance steps in [GPU RPC](abi/gpu-rpc.md#not-built-disconnected).

## Chrome GPU: Ring3 admission/quotas, provider-generation custody & offline F5 (2026-12-11)

- Closed the `vfs_socket.rs` `/dev/dri/renderD128` bypass and wired Ring3
  `devmgrd` + `gpu-policy` enforcement:
  - `libs/rustos-user-abi/src/syscall.rs`: added 64-byte `DevmgrdRenderPolicyRequest`
    (`DEVMGRD_RENDER_OP_OPEN_ADMIT` / `DEVMGRD_RENDER_OP_CLOSE_RELEASE`) and
    `DevmgrdRenderPolicyResponse`.
  - `services/devmgrd/src/render_policy.rs` + `main.rs` + `Cargo.toml`:
    wired `gpu_policy::{Owner, JobGrant, StrikePolicy, Tier}` into `devmgrd`
    with exact-sender checks on open, unforgeable `lease_token` release/fault
    custody, per-owner context cap (`16`, total `64`), GPU/visible byte and
    submit-rate budgets, and 3-strike quarantine per `(pid, owner_generation)`.
  - `kernel/compat/src/user/syscall/linux/service_ops/{vfs_socket,ipc_helpers}.rs`
    & `kernel/compat/src/user/sysops/virtgpu_render.rs`: required `devmgrd`
    admission on every render-node open (closing `vfsd` handle cleanly on
    refusal or rollback, rejecting lazy unauthorized `RenderFile`), enforced
    per-file buffer-object, GPU-byte, visible-byte, and submit-rate bounds in
    Ring0, and drained `CONTEXT_DESTROY` + `DEVMGRD_RENDER_OP_CLOSE_RELEASE`
    on final `close()` / `ioctl()`.
  - `driver-domains/linux/package/rustos-dvm-display/src/rustos-dvm-gpu-rpc.c`
    & `kernel/io-manager/src/io/dvm_gpu_rpc.rs`: bumped shared header
    `OFF_GENERATION` atomically on worker ready and bound `call_for_generation`
    / `fence_wait_for_generation` + `RenderFile` RPCs to the observed DVM
    provider generation (transport drop/restart marks lost without faulting a
    client strike).
  - `tools/xtask/src/{cli.rs,kvm/options.rs,kvm/tests/smoke_options.rs}` &
    `.vscode/launch.json`: added `--dvm-gpu-rpc` offline GPU desktop mode to
    `kvm-run` (`dvm_network_shmem = false`) plus `"RustOS: offline KVM desktop (virgl GPU)"`,
    keeping networked default F5 protected while `--no-sandbox` stays.
- Still open: async out-fence `fence_fd` / PRIME export/import / `uiserver`
  dmabuf compositor import, Chrome `--no-sandbox` removal & GPU child
  separation, `Venus` / `amdgpu` native-context DVM worker + resetless physical
  hang proof, seamless live recovery across DVM restart, and 16-vCPU SMP IPC
  lost-wakeup fix.

## Chrome GPU: context-switch & hardening completion (2026-12-11)

- Root-caused and fixed the virgl `0x1205 / CLEAR 1286` (`GL_INVALID_FRAMEBUFFER_OPERATION`)
  failure in Cloud Hypervisor (`tools/cloud-hypervisor/v55.0-rustos.patch`):
  `virglrenderer`'s `vrend_create_context` calls `make_current(new_ctx->sub->gl_context)`
  without updating `vrend_state.current_ctx`, so the next `submit_cmd` on an
  existing context skipped `make_current` and executed `CLEAR` against the new
  context's empty FBO (`0x8cd7`). Calling `virgl_renderer_force_ctx_0()` after
  initial capset capture and after `VIRTIO_GPU_CMD_CTX_CREATE` eliminated
  `CLEAR 1286 / 0x1205` across all post-fix KVM runs (1-vCPU 6/6 Chrome WebGL2
  draws and 4-vCPU 3/3 Chrome runs had zero DRM/virgl errors).
- Fixed remaining GPU RPC & compat hardening gaps:
  - `rustos-dvm-gpu-rpc.c`: shared `sync_file_completion_status` /
    `post_fence_completion` across `fence_thread` and the full-table fallback,
    reporting `-ETIMEDOUT`/`-errno`/`info.status` instead of faking status `0`;
    rejected 0-byte `TRANSFER_COPY`.
  - `kernel/compat/src/user/sysops/virtgpu_render.rs`: used `u128` intermediate
    math in `transfer_extent` (new overflow test), marked `self.lose()` on
    `TRANSFER_FROM_HOST` short reads, and `mm_broker_ops.rs` checks
    `entry.rights().allows_write()` for writable render-node `mmap`.
  - `services/devmgrd/src/main.rs`: narrowed `/dev/dri/renderD128` open policy
    rights to `render_node_rights()` (`READ | WRITE | IOCTL | MAP`, no
    `ADMIN | TRANSFER`) matching `DEVICE_DESCRIPTORS[3]`, and fixed
    `DISPLAY_DEVICE_DESCRIPTORS` / `INPUT_DEVICE_DESCRIPTORS` indices.
  - `tools/xtask/src/kvm/{gpu_render_selftest.rs,guest.rs}`: allowed only the
    single expected `0x1205 (command 0x207)` error emitted after `clear fenced`
    during `--gpu-render-selftest`, keeping non-selftest runs strict.
- Verification (post-edit, no `MESA_DEBUG`/`VREND_DEBUG`/`LD_PRELOAD`):
  `cargo test -p kernel-compat virtgpu_render::tests` (8/8), `cargo test -p devmgrd`
  (18/18), `cargo test -p xtask kvm::` (234/234), `cargo test -p driver-domain-protocol -p gpu-policy`
  (54 + 18), `virgl` CH `gpu::tests` (4/4), `cargo xtask check`,
  `cargo xtask formal-contracts check`, `make -C driver-domains/linux rebuild-display`,
  and `cargo xtask verify-dvm` passed.
  KVM: `--gpu-render-selftest` (1-vCPU, `sync_file=-5` + 4096px) passed;
  `--mesa-virgl-probe` (1-vCPU) passed; `--dvm-gpu-rpc --launch-desktop chrome.desktop`
  (1-vCPU) passed; `--chrome-gpu-launch-probe` 1-vCPU had Chrome WebGL2 pass 6/6
  with 5/6 overall passes (run 4/6 failed readiness solely due to `ttyS0` line
  interleave splitting `rustos-dvm-gpu: ready` across `rustos-dvm-block: ready`),
  and 4-vCPU passed 2/3 (run 3/3 failed with `WaitForGetOffsetInRange` /
  `pixel-32-32-0-0-0-0` after 5s `storaged` IPC timeout).
- Open/disconnected:
  - Observed intermittent 4-vCPU SMP IPC lost-wakeup stalls unrelated to GPU RPC:
    `endpoint 0x10004` (`vfsd`: `pending=3, parked=0` while `slot 23 task 12`
    remained blocked in `REASON_ENDPOINT_RECEIVE`, causing `dri_gbm.so` read
    timeout `errno=110`), and `endpoint 0x10046` (`storaged`: reply `bits=0x7`
    already present while caller `pid=12 tid=94` remained blocked in
    `REASON_ENDPOINT_REPLY`, `send_ms=5001`).
  - Default interactive `cargo xtask kvm-run` keeps `dvm_gpu_rpc=false` and
    `dvm_network_shmem=true` (`--dvm-gpu-rpc` stays an offline lab topology).
  - PRIME dma-buf/compositor import, Chrome `--no-sandbox` / `devmgrd` per-process
    render quotas, DVM/RustOS restart recovery, and `--profile pr` formal seal
    remain open.

## Chrome GPU: WebGL draw and transport custody audit (2026-12-11)

- Resumed Claude session `bbf4e3ae-2b8b-4b06-90c5-59a73b9042a3`. Kept the
  `--disable-gpu` removal and virtio-only policy. GPU RPC is restricted to
  an offline lab topology until client isolation is qualified.
- `--chrome-gpu-launch-probe` now visits a fixed local page and requires eight
  virgl WebGL2 VBO draws, fence completion, exact samples from inside/outside
  the triangle, and committed Wayland pixels. No software renderer qualifies.
  1-vCPU KVM passed and a debug-enabled 4-vCPU cohort passed 4/4. The final
  worker also passed one 4-vCPU run in a 1/3 diagnostic cohort. These are not
  hardware browser compositing/raster or sandbox acceptance.
- Reproduced `0x1205 / SUBMIT_3D` with a 1-vCPU and 4-vCPU run. Host
  virglrenderer identified display-side contexts, not Chrome's bridge:
  `rustos-dvm-disp` `DRAW_VBO` with GL 1282, and `rustos-dvm-gpu-` `CLEAR`
  with GL 1286. No reliable root-cause fix yet. Another run timed out before
  a Chrome verdict after browser launch; the partial CPU snapshots lacked a
  guest monitor. xtask refuses GPU errors at readiness, hold, and final
  validation, and now archives VMM stderr with each run's other logs.
- Fixed request credit reservation/publication under one lock; a timed-out
  slot is returned only for its matching op/context/ticket. Wrong-context
  fence signals no longer complete a ticket. Closed contexts drop pending
  scoreboard entries without recycling tickets. DVM fence completion checks
  a terminal `sync_file` status, and close logs only after the last worker
  releases its context ref. The boot-only render probe tolerates ENODEV until
  the provider is ready (bounded five seconds).
- Verification: 578 serial runtime ring-proof tests, including 3 new dual
  Loom/Shuttle witnesses; all 27 herd7 baseline/mutant pairs (2 new RPC
  pairs); exact native reply/fence mutants killed 2/2; 10 native RPC tests;
  formal contract registry, `cargo xtask check` and signed DVM verify passed.
  The full PR seal, sandbox, PRIME/compositor import and recovery are open.
  Evidence in `target/chrome-gpu-resume/` and `/tmp/rustos-gpu-rpc-*.log`.

## Chrome GPU: render node, Mesa, `--disable-gpu` removed (2026-12-11, later)

Supersedes the "NOT reached" lines of the entry below.

- Done and verified in 1-vCPU KVM (`kvm-smoke --mesa-virgl-probe`, 12 checks):
  compat `/dev/dri/renderD128` through the RSDVMGR1 channel to the DVM virtio-gpu;
  EGL (GBM platform) + GLES2 from the private LLVM-free Mesa 26.1.2
  (`tools/agent/build-mesa-virgl.py`, `apps/mesavirgl`, ABI-checked against
  noble); a shader triangle through a client array and through a VBO, read back
  byte-exact; `GL_RENDERER` names `virgl (AMD Radeon 780M ...)`.
- Findings that cost time (keep): (1) the EXECBUFFER out-fence is the
  EXECBUFFER call's own ticket (`results[0]==1` is only a flag). (2) libdrm needs
  `/sys/dev/char/226:128/device/*`; the pinned worker now publishes the real PCI
  ids (header identity block, `DvmGpuRpcIdentity`), Ring0 hands them to vfsd via
  `PROC_FACTS_OP_RENDER_IDENTITY`, vfsd serves `sys_render.rs`. The kernel VFS
  serves `/sys` itself, so `/sys/dev` and `/sys/bus` are routed to vfsd in
  `is_remote_namespace_path`. (3) The host reads and writes guest pages
  without transfer ioctls (staging upload/readback), but the compat node keeps a
  shadow, so `EXECBUFFER` pushes every listed shadowed object to the DVM and
  `WAIT` / out-fence / first `MAP` pull it back (`sync_shadow`). Cost: a full
  copy per object per submission (a 1 MiB staging BO each way); optimize with
  dirty tracking later. Bytes written and not yet submitted are overwritten by
  a pull (documented in the source). (4) `kvm-smoke` does NOT rebuild the DVM:
  after editing `driver-domains/linux/package/*/src/*.c` run
  `make -C driver-domains/linux rebuild-display`. (5) Waiting with
  `pgrep -f "xtask kvm-smoke"` self-matches; use `pgrep -x cargo`.
- `--disable-gpu` is removed from `apps/chrome/RUSTOS.package.toml.example` and
  from the ignored local `RUSTOS.package.toml`; both set `LD_LIBRARY_PATH`,
  `__EGL_VENDOR_LIBRARY_DIRS`, `GBM_BACKENDS_PATH` for the Mesa bundle. The
  KVM-only Chrome diagnostic profile has the same env. Evidence:
  `--chrome-gpu-launch-probe --dvm-gpu-rpc`: GPU process initializes EGL (no
  "Failed to get system egl display"), `WebGL2 available`, and the DVM worker
  logs Chrome's context submitting work (`context 5 execbuffers=4 resources=9`,
  counters per context in the DVM serial log). Without `--dvm-gpu-rpc` the
  channel and the identity do not exist and Chrome finds no render node, so the
  GPU path needs that topology.
- 4-vCPU `--dvm-gpu-rpc --launch-desktop chrome.desktop --hold-seconds 60-90`
  passed twice (offline, `about:blank`/unreachable URL, so little GPU work).
- NOT verified / open: (a) one run failed its hold with the DVM kernel line
  `virtio_gpu_dequeue_ctrl_func *ERROR* response 0x1205 (command 0x207)`, i.e.
  the host rejected a SUBMIT_3D as INVALID_PARAMETER during Chrome's GPU
  process startup; it did not repeat in two later runs, cause unknown (a
  worker-side virgl command-id dump showed `END_TRANSFERS len 1023` first);
  find it before relying on this. (b) `--no-sandbox` is still required, which
  the rollout plan's G4 ("normal sandbox only") forbids; this is not the
  sandboxed product profile. (c) No PRIME export / uiserver import: Chrome
  presents through its Wayland shm path, so hardware compositing and hardware
  raster are NOT claimed; only GPU-process init, WebGL2 context creation and
  submitted work are. (d) No real page workload (WebGL draw, video) was run.
  (e) Multi-vCPU PR gate / `formal/verify-all.sh --profile pr` not run; the new
  header identity word and shadow sync have no Loom/Shuttle model. (f) The
  gpu-rpc channel still has no recovery contract. (g) `virgl_format_bytes` and
  the transfer extent logic are untested against real Chrome transfers.

## Chrome GPU: virgl render-node groundwork (2026-12-11, agy continuation)

- agy (antigravity) only investigated ~10 min after pi and changed nothing; the
  goal is the pi instruction: virtio-gpu-only validation, then remove Chrome's
  `--disable-gpu`. **That goal is NOT reached**; `--disable-gpu` is still set.
- Verified (1-vCPU KVM): `kvm-smoke --gpu-render-selftest` PASS in the DVM:
  virtio_gpu 0.1.0, 3d=1, capset 2, context_init, 64x64 B8G8R8A8 resource,
  fenced virgl clear (sync_file signaled), TRANSFER_FROM_HOST readback 4096 px.
  Kernel rule found: non-blob transfers must pass `stride=layer_stride=0`
  (EINVAL otherwise), so the RPC must carry offset-only transfers.
- Added, unconnected to Ring0: `libs/driver-domain-protocol/src/gpu_rpc.rs`
  (RSDVMGR1 transport: 64 MiB aperture, ring depth 64, 128 B records, 48x1 MiB
  data slots; ops GETPARAM..FENCE_SIGNAL; validated encode/decode; 10 tests,
  crate 52 pass). xtask flag + validator (3 tests).
- Not built: ivshmem provisioning for the 5th channel, DVM UIO module/worker,
  Ring0 transport, compat `/dev/dri/renderD128` (shadow objects, mmap,
  sync_file, PRIME), devmgrd admission policy (service ids are capped at 16,
  so policy goes in devmgrd), virgl format table for transfer ranges, uiserver
  import, Chrome flag removal.
- Mesa blocker: Ubuntu `mesa-libgallium` needs `libLLVM.so.20.1` (143.5 MB) >
  the 128 MiB noble runtime cap (and eager file-map copy cost). Lock was
  reverted. Need a custom LLVM-free virgl-only Mesa (`-Dllvm=disabled
  -Dgallium-drivers=virgl`, EGL+GBM, glibc symbols <= 2.39) imported like the
  Chrome importer. Separate known issue: Chrome GPU-process SwiftShader
  "Stale VMA" crash.
- Unverified: multi-vCPU run, formal gates for new files.
- Channel built after the above (same day): `kvm-smoke --dvm-gpu-rpc` passes
  1-vCPU with the new RustOS kernel. The DVM binds `rustos_dvm_gpu_rpc_uio`, the
  worker advertises capsets 0x6 and logs `peer ready`, i.e. RustOS Ring0
  (`kernel/io-manager/src/io/dvm_gpu_rpc.rs`) mapped the 64 MiB aperture and set
  `RUSTOS_READY`. Contract: [abi/gpu-rpc.md](abi/gpu-rpc.md). No render call has
  crossed the channel yet (only unit tests with a scripted peer); the first end
  to end call needs the compat render node. RustOS install logs do not reach the
  debugcon log (no DVM install line does), so readiness is proven DVM-side.
- Next: vfsd route + devmgrd admission for `/dev/dri/renderD128`; compat ioctl
  emulation with shadow BOs, mmap, sync_file, PRIME (new handle kinds touch
  `kernel/ps/src/user/handles*`, `mm_broker_ops.rs`); a C probe app running the
  selftest's virgl clear through it; then the LLVM-free Mesa, uiserver import,
  and only then drop `--disable-gpu`. `--dvm-gpu-rpc` has no recovery contract.

## Chrome GPU: virtual-only follow-up (2026-12-11)

- User selected virtio-gpu only. `--app-dmabuf-virtio-gpu` (incompatible with
  VFIO) passed 1-vCPU KVM: both actual foreign PRIME fds refused with
  `ENODEV` on DVM Linux 6.12.94, both RGBA textures initialized from the
  aperture, virgl blit fenced, CPU readback verified byte-for-byte by RustOS,
  and both ranges revoked/ACKed/scrubbed. This is a staged copy, not a browser
  render submission. Log: `/tmp/rustos-virtio-back-kvm.log`.
- Added `--chrome-gpu-launch-probe` to observe the real browser without the
  disable flag on an offline throwaway volume. The first two attempts patched
  display/launch registry copies on the data volume; runtimed correctly kept
  using the signed boot catalog, so both timed out and CPU snapshots were
  partial (missing monitor). No NIC or DVM passt sidecar was exposed. Replaced
  those attempts with the exact private Chrome-only launch profile in
  `runtimed`; fixed its local data URL to fit both loader argv bounds. The
  final offline KVM painted the real local page without `--disable-gpu` and
  held for 15 s, but WebGL2 was unavailable and Chrome reported no DRM render
  node and two GPU initialization exits. No product flag or catalog change.
  Logs: `/tmp/rustos-chrome-gpu-short-kvm.log` and `build/kvm/rustos-debugcon.log`.
- Chrome's app render-node bridge is still disconnected. The pinned virtgpu
  driver and upstream virgl also reject treating an arbitrary foreign DVM fd
  as a renderer resource. Use a separate render-only virtio frontend and GPU
  owned resources with explicit display staging; keep policy in Ring3. See
  [rollout](chrome-gpu-rollout-plan.md) and [evidence](chrome-gpu-g0-evidence.md).

## Chrome GPU G0: crossed the actual app backing (2026-12-11)

- `--app-dmabuf-probe` now runs a second test after the Wayland path: RustOS
  seeds two non-overlapping 8 KiB exports, a DVM worker receives real
  exporter-local fds, and RustOS compares all 4 KiB of the destination pixel
  page. xtask requires two exact export/revoke/ACK/scrub chains and the DVM
  must refuse a new mmap on each revoked fd.
- The signed DVM rebuild, artifact verification and initial 1-vCPU KVM
  passed with the CPU control mode (not GPU evidence). After tightening
  the worker's mappings, the round trip still passed but the same boot
  timed out on two redundant Wayland debug lines. Its failure CPU snapshot
  was partial (guest monitor unavailable). The validator now uses the real
  snapshot/release and negative protocol result rather than duplicate debug
  lines; WayClick paces retry of the private proof lines. Final 1-vCPU KVM
  passed (exit 0), as did `cargo xtask check`, 9 focused xtask tests and 5
  WayClick tests. Evidence: `/tmp/rustos-g0-kvm-confirm.log`.
- The AMD `1002:1900` physical mode is compiled, not booted: EGL imports to
  a RadeonSI render node, blits, waits for the exact fence and has no CPU
  fallback. Next: authorized resetless physical run, then qualify the
  selected backend's CPU-visible blobs/control pages and reuse. Chrome
  configuration, GPU binding, public ABI and DVM RAM/kernel config unchanged.
  See [G0 evidence](chrome-gpu-g0-evidence.md).

## Chrome GPU G0: first backing evidence (2026-12-11)

- `tools/agent/gpu-backing-probe.c`: bounded one-page Vulkan DMA-BUF copy on
  the host `1002:1900` RADV device. Two seeds, exact fence and all bytes
  matched; an isolated missing-copy control failed with a content mismatch.
- First `--app-dmabuf-probe` boot failed `ENODEV` before display admission.
  The signed test-only WayClick profile now waits within a five-second
  startup budget. xtask requires exact post-use revoke sequence and scrub,
  rejecting startup or wrong-range/ACK evidence. 1-vCPU KVM passed with
  validation of `0x0+0x197000` and forged-fd refusal.
- No Chrome activation or physical host state change. The host AMD and
  virtual cross-VM CPU buffer evidence are separate. The open gate is a
  physical-DVM worker using actual aperture fd imports and verifying the
  bytes from RustOS across a matching fence/revoke, before choosing a
  production backing. See [G0 evidence](chrome-gpu-g0-evidence.md).

## High-risk concurrent custody follow-up (2026-12-11)

- **Scheduler:** old remote-wake duty publication could replace the live
  mailbox entry on slot reuse. The slab mailbox now retains the highest
  generation and serializes record/notification edge changes in its leaf.
  A native test drives the real slot reuse and drain; both model backends
  check the actual owner transitions, slab publication and partial drain.
- **MM:** cache release and central return share claim helpers for ordinary
  release, bulk, drain and spill. Loom/Shuttle check duplicate release vs
  hand-back and simultaneous cache releases; RC11 checks the release edge.
- **DVM input:** actual last-claim retirement and unpublish sequence bound to
  a tracked copy/reinstall witness. A second schedule checks that an
  installer observing absence cannot overtake the modeled unmap.
- **Verified:** all 572 ring runtime tests and the compiled registry, the
  concurrency triangle (25 herd7 baseline/mutant pairs), native MM/PS/I/O
  manager and new mailbox regressions, `cargo xtask check`, SMP/dispatch
  source checks, and all 311 impacted native contract witnesses. Three
  focused implementation mutants were killed. Isolated source copies also rejected
  early frame claim clear and early input unpublication in both backends.
- **KVM:** 4-vCPU `--proc-stress` smoke passed and the process exited zero
  (`maps=653`, `forks=33`, `fork_failures=4`). xtask warned that the PR profile
  was unsealed. Regenerated the stale contract digest and passed
  `cargo xtask formal-contracts check`; no PR seal claimed. IRQ, MMIO and
  remaining allocator/scheduler composition
  limits are in `ring-proofs.md`.

## Loom / Shuttle / herd7 transition audit (2026-12-11)

- Four GPT‑6.1 Terra High audit lanes covered scheduler/IPC, MM/DVM, services,
  and memory ordering. Three implementation-draft lanes followed. Integrated
  source-bound resident ACK, endpoint notification and winsrvd publication
  witnesses; extended the DVM ticket witness to alternate disk WRITEBACK.
- `formal/concurrency-triangle.toml` now includes local x86/RC11 edges; 24
  paired herd7 tests, up from 8, including the TLB activation triangle row.
  Closure rejects orphan litmus, changed mutant predicates and missing compiled
  Loom/Shuttle instances; the cached triangle includes `system-flows.tsv`.
- Ring 3 Win32 handle generations retire before wrap and generic free matches
  the allocating process and kind. One session writer uses the same object
  publication for create, update and retirement. No ABI layout change.
- Verified: all 560 registered ring runtime tests, `cargo xtask check`,
  native `kernel-ipc-runtime` (118), `kernel-ps` (1326), `winsrvd` (63),
  source-conformance static and SMP source assumptions. The cached triangle
  runner passed all 45 scenarios plus 15 local atomic edges; pinned herd7
  rejects all 24 bad outcomes and reaches all 24 weakened controls.
- KVM 1-vCPU smoke passed with both `win-ui-test.desktop` launch and
  `winsrvd: thread attached` markers. The first run used the obsolete
  `rustosdrv: first buffer committed` marker and timed out; its failure
  snapshot was partial (guest monitor socket unavailable). The second run
  checks the session connection, not first buffer/visual correctness.
- Open composition paths and hardware limits are in [ring-proofs.md](ring-proofs.md#follow-up-transition-audit).
  In particular, a coherent-memory litmus is not evidence of DMA order,
  real scheduler/ISR delivery, or cross-process Wine mapping correctness.

## ESP disk + OS disk + persistent per-partition letters (2026-12-11)

- **Done:** `docs/ai/disk-layout-redesign.md` implemented. xtask `disk_image.rs` writes the ESP
  disk (`build/rustos-esp.img`), the system disk (`build/rustos-system.img`, no `EFI/`) and the
  OS disk (GPT: P0 `RUSTOSSYSTEM` 4 GiB read-only/hidden = `/`, P1 `RUSTOSC` 4 GiB = `C:`);
  `--os-disk`/`--disk` replace `--data-disk`/`--extra-disk` (cli, smoke_args, options, help,
  chrome_probe, launch.json, bench script, docs); existing `--os-disk` refreshes only P0 in
  place. storage-core `PartitionInfo` has `guid`/`type_guid`; vfsd `LetterBook`
  (`/data/.rustos/drive-letters`, GUID or FAT serial keys) with tests; boot log line
  `vfsd: drive letters stored=<bool> book=[...]`.
- **Verified:** `cargo xtask check`; `cargo test -p xtask -p storage-core -p vfsd`; 1-vCPU
  `kvm-smoke` default and with `--os-disk`/`--disk`; two boots of `--chrome-compat-probe
  --chrome-probe-persist first/second` (505 checks, persist marker survives, letter `D` for
  the same GUID); a third boot with the two disks in swapped attach order kept `D` for the
  old disk and gave `E` to the new one.
- **Deviation / risks:** the RustOS VM boots the read-only `build/rustos-system.img` rather
  than the OS disk (Cloud Hypervisor's advisory image lock rejects RW+RO on one file), so the
  formal boot-image hash no longer covers `BOOTX64.EFI`. A default run without `--os-disk`
  has a per-run OS disk with a RAM `C:` unless `--writable-storage`. System tree must fit the
  4 GiB P0 slot (now ~1.1 GiB). FAT32 4 GiB file cap on `C:`. `formal/verify-all.sh --profile
  pr` and multi-vCPU smoke were not run. User's `c.img`/`d.img` are old format (recreate;
  `d.img` would still attach as a data disk with a constant GUID).

## Windows drive letters as vfsd volumes, 4 GiB disks (2026-12-10)

- **Done:** `X:` -> `/drives/x` in `translate_dos_path`; vfsd `drive_letters.rs`
  + mount table (`/drives` carrier, `/drives/c` = `/data` alias or 512 MiB RAM drive,
  `D:`.. for extra partitions); `drive_c` default `/drives/c`; boot disk 4 GiB and
  writable data partition 4 GiB (sparse, streamed carry-over). Fixes found on the way:
  vfsd Win32 directory notify never emitted IN_CREATE for Win32 watches and the poll
  `response.value` was clobbered by the payload length (kernel read it as overflow);
  `NtAreMappedFilesTheSame` for vfsd-backed views via `Win32ProcessObjects.view_backing`.
- **Verified:** vfsd/kernel-compat/user-abi/platform-profile/xtask unit tests,
  `cargo xtask check`, 4-vCPU nt-probe KVM smoke PASS (0x7b) in default and
  `--writable-storage` modes; with the probe's `FlushFileBuffers`, the C: tree
  (USERS, WINDOWS, PROGRAM FILES...) is on the data partition of the host image.
- **Not verified:** KakaoTalk end to end on the new C:; C: performance via vfsd IPC
  instead of kernel tmpfs; PR gate (`formal/verify-all.sh --profile pr`).
  `formal/check-kernel-policy-boundary.sh` already fails on `/dev` literals in
  `kernel_vfs/mod.rs`, so `formal/selftest.sh` and the gate cannot seal; not touched.
  Data is only durable after fsync/FlushFileBuffers (vfsd flushes the device on
  fsync only); that is pre-existing.
- **Disconnected / next:** old 36 MiB `--data-disk` files must be recreated.

## Multi-disk drive letters through the DVM block transport (2026-12-10)

- **Done:** one aperture carries up to 8 disks. Disk 0 is the header record; disks
  1..=7 are 128-byte L0-signed `DvmBlockDisk` records in the header page, the signed
  `extra_disks` count sits at header bytes 68..72, and each request names its `disk`
  (bytes 36..40). Kernel (`io-manager` `disk_view`, table re-compared on every live
  check, broker ABI v5 with `disk`/`disk_count`), storaged (disk selector in
  `CommercialMaxProtocolHeader.flags`), vfsd (`BootBlockDevice::open_disk`,
  `MountTable::mount_extra_disk`: next free letters after the boot disk's partitions),
  Linux bridge (disk N = Nth admitted controller in PCI-path order; exact count must
  equal the signed count), UIO header check, init script (<= 8 controllers), xtask
  (`--extra-disk`, repeatable, <= 7, implies writable storage; 1 GiB sparse GPT+FAT32
  created if missing and kept across runs; signed table; Cloud Hypervisor `--disk`
  list in disk order). Windows side: `drive_map.rs`, dynamic `\??`/`\Device`,
  `GetLogicalDrives`, ProcessDeviceMap, `\Device\HarddiskVolumeN`, FILE_DEVICE_DISK_FILE_SYSTEM
  so `GetDriveType` is DRIVE_FIXED. nt-probe `check_drives()` writes and reads back a
  file on every drive in the map.
- **Verified:** 4-vCPU `--writable-storage --extra-disk two.img --launch-desktop
  nt-probe.desktop` KVM smoke PASS (0x83): `drive C: writable`, `drive D: writable`.
  On the host, `two.img` holds FAT32 `EXTRADISK` with `ntprobe-drive.txt` (LFN + 8.3
  entry, 2 bytes `D:`). Single-disk smokes at 4 vCPU and 16 vCPU/6144 MiB still pass.
  `formal/run-implementation-mutations.sh --check` passes (1892 rows; one anchor in
  `dvm-stale-completion` moved with the per-disk completion check), source-conformance
  passes (1604 checks), formal preflight 22/24: the two failures are the pre-existing
  `kernel-policy-boundary` (`/dev` literals in `kernel_vfs/mod.rs`) and `selftest`,
  which fails only on that same check.
- **Bugs found on the way:** vfsd required a clean-cache proof for every disk and
  returned EAGAIN (`WouldBlock`) on disks other than 0, shown as ERROR_PATH_NOT_FOUND;
  `BootBlockDevice::read_cache_proof` is now `None` for `disk != 0`. UIO rejected any
  non-zero header bytes 68..72. `GetDriveType` saw device type 7 instead of 8.
- **Not verified / disconnected:** the mutation rows were only anchor-checked, not
  killed (PR gate `formal/verify-all.sh --profile pr` not run); the TLA
  `DvmBlockTransport` model and the ring proofs have no per-disk dimension (the new
  table-compare and `disk_view` are not model-checked); second-run persistence on the
  same `two.img` was not re-booted (the file is kept by construction); `block-evidence-v1`
  still describes disk 0 only; extra disks use `read_direct` (no read-ahead or page
  cache); a same-size disk swap is not detected (identity is geometry + generation);
  per-drive volume label/serial is not implemented (FileFsVolumeInformation is
  generic); data is durable only after fsync/FlushFileBuffers; `WIN_RW_FAIL` log in
  `nt_read_or_write_file` is kept on purpose; KakaoTalk end to end on D: untested.

## agy session completion: Win32 features, PR-gate speed (2026-12-09)

- **Done:** agy's four Win32 features (PAGE_GUARD/lazy commit, PE/NLS cache,
  thread suspend/context with the `win32_stop` proof, write-watch/Job/
  `NtNotifyChangeDirectoryFile`/`NtCreateUserProcess`) are kept and verified;
  duplicated code was folded into `Cohort::set_gate` and
  `win32_stop::reset_constructed_task`. `winsrvd` session ingress is a
  registered validator (9 mutants, `validator:winsrvd-session-ingress`).
  Stale mutation, concurrency-triangle and SMP-source anchors were repaired.
- **PR-gate over-invalidation:** `.md` is exempt from `source_tree_sha256`
  (`formal/binding-exempt-paths.txt`, last match wins; `formal/**` and
  `AGENTS.md` stay bound). `ring-proofs` now runs Kani in one `-j` call beside
  loom/shuttle and is cached through `formal/lane-cache.py`
  (`docs/ai/ring-proofs.md`).
- **Verified:** `cargo xtask check`; native tests for kernel-ps (1326),
  kernel-compat (661), winsrvd (60); ring-proofs lane cold pass (60 Kani,
  386 proofs) and cached reuse; implementation-mutation registry check;
  `formal-preflight.sh` 22/24; 4-vCPU `kvm-smoke` for `nt-probe.desktop`
  (`--expect 'ntprobe: PASS'`) and `kakaotalk.desktop` (45 s hold) both passed
  with no guest exit. The KakaoTalk run does not prove a window was created.
- **Not verified:** PR seal. `formal/selftest.sh` still fails only on the
  `/dev` kernel-policy-boundary guard (see the older blocker below); the
  other gate lanes were not rerun in this batch, and that `.md` edits keep an
  existing seal valid was not exercised end to end. The concurrent
  loom-beside-Kani runner ran once under `lane-cache`; no repeat for flakiness.

## Hangul, Windows startup cost, declarative registry seed (2026-12-09)

- **uiserver Hangul:** `ui.conf` `fallback =` names a second face
  (`fonts/ui-only/NotoSansKR-Medium-subset.otf`, kept out of `fonts/` because
  `stage/browser_runtime.rs` installs every top-level font there as a system
  font). `glyph_atlas::FallbackRaster` rasterizes characters the baked ASCII atlas
  lacks, cached (4096 glyphs); the runtime asset loader attaches it (about +250 ms
  on that background thread). Verified by screendump: KakaoTalk caption
  "카카오톡 업데이트".
- **Wine-side Hangul:** GDI has no per-glyph fallback beyond FontLink. Wine keys
  `FontLink\SystemLink` by the face *full name* (`Noto Sans Regular`, not the
  family) and ignores values named after a `FontSubstitutes` alias; the seed
  (`registry_seed::KEYS`) links the Noto Sans/Mono faces to
  `NotoSansCJK-Regular.ttc,Noto Sans CJK KR`. Verified in `win-ui-test`
  ("한글 표시 시험" drawn through `TextOutW`). KakaoTalk's own dialog body was
  boxes before the key fix; not re-screenshotted after it.
- **Registry:** every seeded literal moved to `libs/rustos-user-abi/src/registry_seed.rs`
  (`KEYS`, `SYMLINKS`, `paths`, `fonts`); `registry.rs` only renders it. The two
  font alias lists (they had diverged) are one table now.
- **Startup cost:** `Static` Win32 admission (`win32_admission.rs`) removes the
  Ring0->syscalld IPC for read/write/close/console/virtual-memory ops
  (NtReadFile alone was ~78k calls in a KakaoTalk start; before this about 2.4 s of
  its startup was admission IPC, estimate from the profile, not re-measured as a
  before/after pair). `freetype.c` keeps font mappings (patch 17) so a process
  copies each font file once instead of twice. Not fixed: every Windows process
  still reads ~150 system font files whole at start (~0.7 s, no lazy file mapping
  in the Windows path; the real fix is lazy `NtMapViewOfSection` or stream-based
  face enumeration), Themida's user CPU (~2.4 s), KakaoTalk reading thousands of
  skin PNGs.
- **Owned dialogs (message box misplacement):** the first centering used the
  stale first-commit size of a Wine popup; uiserver now keeps the parent's center
  and re-centers each buffer size until the user moves/resizes, paints an owned
  window right above its owner (raised/minimized with it) and gives it no taskbar
  button (`docs/ai/abi/winui.md` "Owned dialogs"). `win-ui-test` opens a captioned
  owned dialog at (16,16) as the guest check. Not done: modal input blocking
  (`xdg_dialog_v1`). The real KakaoTalk disk-space box is not reproduced by smoke.
- **ELF/EXE credential split (fixed, found by the survey of ABI branches):** Linux
  `setuid`/`setresuid` wrote `LinuxPosixPolicy` ids while peer credentials, `/proc`,
  IPC stamps, ownership and `logical_admin` read `ProcessSecurityContext`, so a
  privilege drop was invisible to them. The ids (+ saved ids) now live only in
  `ProcessSecurityContext`; `LinuxPosixPolicy` keeps rlimits/umask/nice/pgid/sid.
  `cargo xtask abi-branches` (in `check`) ratchets every `UserAbi::Linux/Windows`
  branch (tag `abi(dispatch|identity|guard|policy)` or baseline). The 51 existing
  sites were tagged from their shape (generic `guard` reason for the Linux-only
  operations), not audited one by one. Not checked: `services/syscalld`
  `linux_policy.rs` still has its own `handle_setuid` (is it live or a leftover?).
- **Wine/Windows contract survey (2026-12-09, from the Wine tuning question):** fixed
  `CREATE_SUSPENDED` (wrong flag value 0x4 vs 0x1), real suspend counts for unstarted threads,
  honest `STATUS_NOT_SUPPORTED` for running threads (was fake success), thread exit codes
  (`GetExitCodeThread` always 0). `nt-probe` `suspend.*` guards it (76 checks pass), KakaoTalk
  still reaches its update dialog. **Open, ordered by value:** (1) stop a running Windows thread +
  Get/SetThreadContext of another thread (needs scheduler work, see `abi/win32-nt.md`); (2) PE
  image/file views copy the file per process (`nt_map_view_of_section`, `map_pe_image_section`)
  instead of sharing frames like the ELF library object path, with a 32 MiB image/view cap;
  (3) `PAGE_GUARD` ignored and commit is eager; (4) no `NtCreateUserProcess`/Job objects/
  `NtNotifyChangeDirectoryFile`/`NtGetWriteWatch`; (5) overlapped I/O is synchronous (no
  `STATUS_PENDING` outside socket connect), `C:` names are lower-cased, registry is not persistent.
- **Unverified:** `formal/verify-all.sh --profile pr`; resize/maximize and a real
  click on a decorated window; wall-clock win-ui-test/KakaoTalk start after the
  admission change (the last profiled KakaoTalk run showed t=7.8 s total with
  `0x6` NtReadFile 1.8 s, `0x28` 1.1 s, `0x5b` 2.0 s waiting).

## Windows pointer input + server-side window frame (2026-12-09)

- **Done:** `winsrvd` `get_window_children_from_point` returns the full z-ordered hit list (descendants first, the
  queried parent last, `geometry::windows_from_point`); before, win32u dropped every mouse message
  (`peek_message dropping msg 201`). The vendored Wayland driver now asks uiserver for server-side decoration
  (`zxdg_toplevel_decoration_v1`, `pGetWindowStyleMasks`, configure inset) for captioned windows, so the title bar and
  min/max/close are uiserver's; it also acks and commits a processed configure on its own (a window that paints once
  never got its frame otherwise). Contracts: `docs/ai/abi/winui.md`, `docs/ai/abi/winsrvd.md`,
  `vendor/wine/RUSTOS-PATCHES.md` entry 16.
- **Verified:** `cargo test -p winsrvd` (56), `cargo xtask formal-contracts check`, KVM 4 vCPU:
  `win-input-probe` PASS (SendInput click), KakaoTalk and `win-ui-test` show the uiserver title bar.
- **Not verified:** a real pointer click through uiserver -> wl_pointer -> a decorated Wine window; resize and
  maximize with the configure inset; `formal/verify-all.sh --profile pr`; the KakaoTalk dialog progress bar
  was missing once in a decorated screenshot (timing vs surface-size not isolated).
- **Known limit:** uiserver's caption font is an ASCII-only atlas, so Hangul titles show `?`. Fix needs runtime
  glyph rasterization plus a CJK font asset (Noto Sans CJK is only in the Wine image).
- `apps/windows/win-input-probe` stays as the mouse regression guard.

## exe/elf unification: personality state published by loaderd, no Ring0 identity literals (2026-12-09)

- **Done:** `loaderd` embeds the platform profile (`services/loaderd/build.rs` via `libs/platform-profile`) and
  publishes it (`windows_platform.rs`, `pe_loader.rs`) before the first PE image is mapped; the `.exe` gate,
  `services/runtimed/src/platform.rs`, the staged `platform.conf` and xtask's `write_platform_profile` are removed.
  `WindowsPlatform` is v2 (176 bytes: + user, computer, `drive_c`); `[identity]`/`[windows]` sections in `ui.conf`.
  `rustos_user_abi::platform::layout` holds the only Windows path/env tables; `registry.rs` (`apply_identity`),
  `nt_dispatch.rs` DOS-path translation and the `C:` tree, and loaderd's default PE environment use them, so the
  `/tmp/win-c`, `rustos`, `RUSTOS` and `C:\users\rustos` literals are gone from Ring0 and loaderd.
- **Design choice vs the earlier proposal:** the Windows default environment is derived from the shared `layout`
  tables instead of a new `windows` scope in `runtime-env.tsv` (the registry needs the same values, so one Rust
  table serves both; a tsv scope would have been a second source).
- **Not done:** `C:` is a profile path (default `/tmp/win-c`, RAM-backed TmpFs, parent must exist), not a
  vfsd-registered mount; the two font alias tables in `registry.rs`; `ui.conf` edits need a loaderd rebuild (the
  runtime `/assets/ui` override only affects uiserver).
- **Behaviour change to know:** a PE now fails at launch (`pe step failed ... publish-platform`) if the kernel
  refuses the record; before publication `C:` maps to a non-existent host path (not found).

## Wine/RustOS platform profile: one source for locale, time zone, DPI (2026-12-09)

Plan and contract: `docs/ai/wine-platform-profile-plan.md`, `docs/ai/abi/winui.md` "Platform profile". Korean is the
shipped default (LCID 0412, ACP/OEMCP 949, KST, 200% -> DPI 192).

- **Done:** `libs/platform-profile` (typed parser/renderer shared by uiserver, runtimed, xtask; `output_scale`,
  `system_dpi = 96 x output_scale`); xtask stages canonical `platform.conf`; runtimed publishes it with
  `SYS_RUSTOS_WIN32_PLATFORM_PUBLISH` (0x5255_0078) before the first `.exe` launch only (publishing from the generic
  exec-env path made the uiserver bootstrap fail once with EAGAIN while the boot volume was not ready); kernel-compat
  renders it into the registry (`Nls`, `TimeZoneInformation`, `Time Zones\<zone>`, `LogPixels`), NLS init, TEB,
  `NtQueryDefaultLocale`, `SystemTimeOfDayInformation` bias and `SystemCurrentTime/DynamicTimeZoneInformation`.
  No default in Ring0: an unpublished profile fails NLS init with `STATUS_NOT_FOUND`.
- **Bugs found on the way (fixed):** `NtQuerySystemInformation` returned a hard-coded "UTC" zone with bias 0, so
  `GetTimeZoneInformation` failed (`TIME_ZONE_ID_INVALID`: key "UTC" absent) and `GetLocalTime` was UTC;
  loaderd wrote `0x0409` into the TEB `CurrentLocale` (now 0, resolved lazily from the user LCID).
- **Verified:** `ntprobe: PASS (0x3c checks)` (4-vCPU KVM; new `platform.*` checks: ACP, OEMCP, LCIDs, TZ bias,
  local-time offset, system DPI after `SetProcessDPIAware`); `kakaotalk.desktop` 4-vCPU run boots and renders the
  update dialog with a 2880x1800 output; `cargo xtask check`, `formal-contracts check`, native syscall numbers;
  unit tests for platform-profile, rustos-user-abi, runtimed, xtask, kernel-compat (incl.
  `registry_renders_the_shipped_platform_profile`), loaderd, uiserver.
- **Not verified:** the KakaoTalk main window / `x2.0` skin (the run stops at the update dialog; its text is tiny
  because TrueType rendering is unavailable, see below); `formal/verify-all.sh --profile pr`; Windows processes
  started outside runtimed while unpublished (they fail NLS init by design); no Loom proof (the publish slot is a
  `spin::Once`).
- **KakaoTalk "tall, blurry" window (fixed, 4-vCPU KVM trace, not yet seen on screen):** with DPI 192, KakaoTalk
  (manifest `dpiAware=true`) ran unaware because Wine ignores manifest awareness, so it built its x1 skin
  (main window 392x642) and Wine scaled it up; `winsrvd` also wrote constant `dpi_context=0`, `dpi=96:96` into every
  window, so the updater dialog became a 1616x516 window around an 808x258 picture. Now the manifest is applied
  (`0xc011` system-aware), the main window is 784x1284 (= 2 x 392x642, the x2.0 skin) and the updater is 808x258 with
  no white area. The main login window did not appear within the 170 s hold, so its pixels are unchecked.
- **Stale driver file (deleted):** the active display driver is Wine's own `vendor/wine/dlls/win32u/wayland/*` over
  `wayland_pe_client.c` (`rustos_wayland_init_driver`). The untracked, unbuilt `rustosdrv.c` was removed at the user's
  request; older entries below that describe it ("verified `rustosdrv: connected output`") are history.
  `win32u/rustos/key_repeat.h` and `key_repeat_test.c` were only used by it and are now unreferenced.
- **Remaining:** P4 (user/profile paths and font alias tables from the profile), P5 (change notifications), `LANG`/TZ
  for Linux apps from the same profile, FreeType under `RUSTOS_WIN32U_PE` (text is bitmap-font tiny at 192 DPI).

## F5 restage: boot disk writer (2026-12-09)

`cargo xtask kvm-run --build` spent ~155 s of a ~165 s restage in `write_boot_disk_image`; every other stage
phase together is ~5 s, and a no-change build is 0.2 s (stamp). Cause (perf + `stage:` phase timings, which are
now always printed): the whole 1 GiB / 10.7k-file tree was pushed through `fatfs` file by file in the
unoptimised debug xtask (per-path directory walks, every payload byte through `CachedDiskIo`), then read back
through `fatfs` again to verify.

- **Now:** `tools/xtask/src/stage/fat_image.rs`. `fatfs::format_volume` still writes the boot sector; the module
  reads the geometry back (FAT16 or FAT32; FAT12 refused), plans the tree (short names as `fatfs` derives them,
  LFN slots, case-fold collisions are an error instead of a silent merge), writes directories, both FATs and
  FSInfo once, and `copy_file_range`s each file into its contiguous run. `verify` mounts the image with `fatfs`,
  walks it, and compares every file's size and extents with its source (exact file set, no extras).
  Boot disk step 151 s -> ~1.9 s; restage 155 s -> ~6 s.
- **Verified:** `cargo test -p xtask` stage and `fat_image` tests (FAT16 edge sizes/collisions, FAT32 with a root
  chain and FSInfo, root overflow, out of clusters, corrupted payload, stray file); `fsck.fat -n` on the real
  image (10977 files, clean; its only note is the boot-sector label with no root label entry); 1-vCPU
  `kvm-smoke` and a 4-vCPU `--launch-desktop nt-probe.desktop` boot (`ntprobe: PASS`; private contract writes
  into the new image through `fatfs` work).
- **Not changed, ~1.3 s per launch:** `kvm-run` still copies `build/rustos-boot.img` to `build/kvm/dvm-block-disk.img`
  (ext4 has no reflink). Linking instead needs the stage to replace the image by rename rather than truncating it in place.
- **Remaining restage cost:** `ld-cache+aliases` 2.2 s, `prebuilt-runtime` 0.7 s, `manifests` 0.5 s. The image
  layout differs from the old `fatfs` order (children by name, files contiguous in path order), not in content.

## Loom/Shuttle coverage sweep (2026-12-09)

Request: put Loom and Shuttle on every lock-free path that had none, and fix
the bugs they find. Contract and coverage table: `ring-proofs.md`
("Windows startup follow-up").

- **Bugs found by both backends and fixed:** `runqueue/wait/protocol.rs` advanced the wait epoch on a refused
  arm (`try_publish_arm`) and a refused wake (`wake`), invalidating the live wait's retry token; both now advance only on
  success. `dissolve_paired_to_blocked` advanced the epoch when restoring the same wait; `restore_paired_wait`
  now keeps the serial unless `(kind, id)` changes. APC slot: a stalled reclaimer could remove a different target's
  later APC through the shared `READY` value (exact tickets now). KUSER frame and bias were elected independently
  (one installer owns both). These are scheduler defects, not shown to cause the recorded 5 s stalls.
- **New source-bound witnesses:** `win32_apc`, `kuser_publication`, `process_identity_word`, plus extensions to
  `allocator_upper` and `wake_retry_queue_audit` (registry in `formal/ring-proofs.d/*.tsv`; `run-source-conformance.sh
  --static-only` added).
- **Verified:** `check-ring-proofs.py` + `cargo test` in `formal/ring-proof-kernel` (544 + 1 passed, 181 s);
  `run-source-conformance.sh --static-only`; native `kernel/ps` (1324) and `kernel/compat` (659) tests; `cargo xtask check`.
- **Not run:** `formal/verify-all.sh --profile pr` (push gate), mutation lane for the new witnesses, KVM boot with
  the epoch change. Not covered by a proof: Win32 waiter-to-scheduler notification, winsrvd/Wine shared memory,
  HAL exception hook/IDT installation.

## NT surface completion: user APCs, tokens, information classes (2026-12-08)

Owner contract: `abi/win32-nt.md`. Everything below is unit-tested; the guest
behavior is covered by `apps/windows/nt-probe` (`ntprobe: PASS (0x3c checks)` in
4-vCPU KVM, `--launch-desktop nt-probe.desktop`) and `kakaotalk.desktop` (45 s
hold, no `WIN_UNKNOWN_SYS`, no `WIN_APC_DROP`).

- **Added:** alertable waits and user APCs (`NtQueueApcThread[Ex[2]]`,
  `NtTestAlert`, alertable `NtDelayExecution`/waits, nested `KiUserApcDispatcher`
  frames); `token.rs` (tokens, `NtAdjustPrivilegesToken`, `NtDuplicateToken`, pseudo handles -4/-5/-6,
  `STATUS_BUFFER_TOO_SMALL` size probes); `NtCancelIoFile[Ex]`; FSCTLs; file classes 7/8/16/17/18, volume 1/7,
  accurate access/change times; process classes 3/12/21/22/27/29/33/43 and thread classes 2/3/13/14/16/17/20/22/24;
  `NtQuery/SetTimerResolution`.
- **Bugs found and fixed on the way:**
  - `NtQueryInformationToken` returned `STATUS_INFO_LENGTH_MISMATCH` for a short buffer, so the two-call
    `GetTokenInformation` pattern failed (`ERROR_BAD_LENGTH` instead of `ERROR_INSUFFICIENT_BUFFER`); it also
    ignored the token handle and `TokenLinkedToken` wrote 4 bytes for a handle. `NtOpenThreadToken` returned the process token.
  - `nt_wait_for_alert_by_thread_id` re-checked the alert flag before registering its waiter, so an alert raised in
    between was lost; it now re-checks after registering.
  - Windows context selectors: `NtContinue` returns with `iretq`, and the GDT selectors are 0x23/0x1b, not 0x33/0x2b.
    The first APC frame used 0x33/0x2b and faulted (`#GP` -> `STATUS_ACCESS_VIOLATION` at the `iretq`). The APC frames,
    `nt_raise_exception` machine frame and the new-thread `CONTEXT` now use the live selectors.
  - `GetFileInformationByHandle` (needs `FileAllInformation`) and volume class 1 were `STATUS_INVALID_INFO_CLASS`.
- **Remaining / not verified:** `NtSetInformationToken`, `NtNotifyChange*`, job objects, process/thread times, thread
  name storage (`SetThreadDescription` is accepted but not stored), `FileNameInformation`, special user APCs, windowed
  KakaoTalk visibility, `formal/verify-all.sh --profile pr`, Loom/Shuttle proofs for the APC pool and the
  alertable-wait registration (`apc.rs` is a CAS pool; a model of `has_pending` vs `queue_user_apc` wake would be the proof).
  `NtQuerySystemInformationEx(181)` with a process handle that is not resolvable stays `STATUS_INVALID_HANDLE`.
- **Perf items still deferred** are those listed under the bottleneck batch below.

## Kernel bottleneck batch from the Wine researcher report (2026-12-08)

Each report claim was checked against the tree before acting on it.

- **Done (unit-tested; KVM result below):**
  - Item 1, `syscalld` round trips: `rustos_user_abi::syscall::win32_offload_policy` classifies every Win32 offload op as `Validated`, `Unconditional` or `Unknown`. `syscalld` dispatches on it and the kernel's `admit_syscalld` skips the Ring0 -> Ring3 -> Ring0 call for `Unconditional` ops, which `syscalld` admitted without reading the request (identity fields come from the kernel snapshot, so the call decided nothing). A `Validated` op without a validator is refused. The 14 validated ops (file read/write/close, console mode, VM alloc/free/protect/query, system information, affinity, processor number) still ask `syscalld`.
  - Item 4, VMA bookkeeping: `Win32ProcessObjects::vmas` is now `Win32VmaMap` (`kernel/ps/src/user/win32_vma.rs`), a non-overlapping, coalescing run map. The old unsorted `Vec` could hold overlapping entries after a commit inside a reservation, ignored partial decommit/protect, and was scanned linearly. Commit across adjacent runs of one allocation now works; `VirtualQuery` region extents follow the runs.
  - Item 2, waiter table: `WaiterTable` keeps an occupancy bitmap, so wake, register and removal visit live waiters only. The old `[Option<SyncWaiter>; 256]` scan copied each ~1.6 KB `Copy` slot through `is_some_and`.
  - Item 5, transport (partial): `rustos_server_call` sends header plus data as one `sendmsg` (requests above 256 KiB keep per-chunk sends) and receives the reply header together with the start of its payload. Typical call: 2 syscalls instead of 3-4.
  - Item 7, QPC: the invariant-TSC origin and scale are published at `KUSER_SHARED_DATA+0xf00..0xf18`; `RtlQueryPerformanceCounter` reads them with `rdtsc` and no syscall. `NtQueryPerformanceCounter` uses the same fixed-point formula, so the two paths agree. Only published while the invariant TSC is the clocksource, otherwise the syscall remains.
- **Refuted or not worth it, with evidence:**
  - Item 3, "skip the 32 `movdqu` at syscall entry": the save is the user FP context custody for a task that blocks or is preempted inside the syscall (`SavedContext` is built from that frame); skipping it would corrupt user XMM state. Not changed.
  - Item 3, `wrfsbase`: `FsBase::write` is one of three `wrmsr` per switch; the other two (`GS_BASE`, `KERNEL_GS_BASE`) cannot use `wrgsbase` without an NMI-unsafe `swapgs` window. Gain is one MSR write (~2% of the 5k-cycle IPC budget), needs `CR4.FSGSBASE` on every AP. Not done without a measurement.
  - Item 7, `exception.c` `WINDBG_*` dumps: already removed earlier this session.
- **Deferred (large, needs measurement or a cross-service ABI):**
  - Item 4: demand-zero/2 MiB commit (needs a Win32 fault hook), shared PE/NLS pages with CoW, `PAGE_GUARD` and `PAGE_WRITECOMBINE` (`protect_to_page_flags` still masks `& 0xff`, so a guard page is silently an ordinary page).
  - Item 5: shared-memory SPSC ring for `winsrvd`, epoll instead of rebuilt `pollfd` vectors.
  - Item 6: `vfsd` composite ops (`open_with_stat`, `getdents_with_stat`) and a read-snapshot registry.
  - Item 2: per-object wait queues and a Ring0 address futex shared with Linux. The remaining global tables (`WIN32_THREAD_ALERTS`, `WIN32_IOCP_QUEUES`, `WIN32_NAMED_SYNC`) still scan linearly.

## KakaoTalk compat continuation: SEH, timers, static-review fixes (2026-12-08)

- **Verified (`kakaotalk.desktop`, 4 vCPU KVM, before the last batch of info-class edits):** KakaoTalk passes Themida, SEH/VEH delivery, C++ exceptions, window and dialog creation, wayland driver init and runs its message loop with no err/exception output except one legitimate `GetDlgItem` miss. Whether a window is actually *visible* is **not** confirmed (uiserver only logged a 0x0 "Wayland App" surface).
- **Implemented this session:**
  - Exception delivery: `user_exceptions.rs` latches CR2 and passes the xmm image; `build_windows_exception_payload` fills MxCsr/xmm; `#GP` reclassified (privileged instruction -> `STATUS_PRIVILEGED_INSTRUCTION`); user write targets are pre-faulted before `copy_to_user`. `NtContinue`/`NtContinueEx` are an `iretq` asm path in `vendor/wine/dlls/ntdll/signal_x86_64.c` (restores rcx/r11, which the kernel `SyscallFrame` cannot).
  - `loader.c` callback stack: depth 56, abandoned frames popped on unwind (fixed `WM_NCCREATE` failing for nested windows).
  - `winsrvd`: `get_window_list` follows Wine sibling/children semantics (fixed MFC `GetDlgItem`/`CNotSupportedException`); `get_window_info` size-0 query; `update_rawinput_devices`/`get_rawinput_buffer`; non-success replies are logged (first 4 per request/status).
  - NT sync: waitable timers (`sync/timers.rs`, `Win32SyncBody::Timer`, wait loop sleeps to the earliest due timer); IOCP requeues an entry when the user write fails; `NtSignalAndWaitForSingleObject`; `NtCreateKeyedEvent` (same process-private keyed event as `NtOpenKeyedEvent`).
  - Info classes: process 18/20/24, file 6/35/59; `NtSetInformationFile` now applies `FileBasicInformation` access/write times through `vfs_set_fd_times`, handles `FileDispositionInformationEx`, accepts mode/completion-notification classes and returns `STATUS_INVALID_INFO_CLASS` otherwise (was fake success). `NtSetInformationProcess/Thread` accept only validated advisory classes, really clear TLS cells for `ThreadZeroTlsCell`, return `STATUS_NOT_SUPPORTED` for another thread's affinity.
  - Removed instrumentation: `exception.c` WINDBG dumps (file reverted to upstream), `WINDBG_MSGBOX`, RNG success logs, first-`wine_server_call` log, `WIN_SEC_TRACE`, `winsrvd` `TRACE_ALL`.
- **Still unimplemented (callers get an explicit error, not fake success):**
  - Syscalls outside `WineNtApi` return `SYSCALL_ERR_INVALID` (logged as `WIN_UNKNOWN_SYS`): `NtSetInformationToken`, `NtNotifyChange*`, job objects. (User APCs, `NtCancelIoFile*`, `NtAdjustPrivilegesToken`, `NtDuplicateToken` and the timer-resolution calls were added later the same day; see the next section.)
  - Not implemented: process CPU times (`ProcessTimes`; only per-thread CPU time exists) and thread times, further `NtQuerySystemInformation` classes, non-AFD `NtDeviceIoControlFile`, Get/SetContext of other threads. winsrvd `get_process_idle_event` (needs Ring0 handle minting; `WaitForInputIdle` fails), non-basic `send_message` kinds, d3dkmt_* and process-enumeration requests.
  - Unix-side calls with no RustOS fallback: secur32 Schannel/GNUTLS, msv1_0 NTLM, crypt32 root store, dnsapi, netapi32, winspool, dwrite. TrueType text (`init_freetype_lib`). `KUSER_SHARED_DATA` at `0x7ffe0000` is outside the user PML4 slot.
  - Keep as failure-only diagnostics: `WINDBG_*` ERR lines in `user32/win.c`, `win32u/window.c`, gdiplus, windowscodecs, `advapi32/crypt.c`; `GetDlgItem` miss log in `user32/dialog.c`.
- **Not run:** `formal/verify-all.sh --profile pr`, Loom/Shuttle proof for `winsrv_wake` and the timer wait path.

## winsrvd bring-up, win32u Wayland driver, and KakaoTalk bring-up (2026-12-08)

- **Done & verified (`win-ui-test.desktop` KVM):**
  - `services/winsrvd`: completed clipboard (`clipboard.rs`), hooks (`hook.rs`), paint/regions (`req_paint.rs`), input/focus/capture/foreground (`req_input.rs`), and 100 generated request handlers (`gen_winsrv_protocol.py --check`, 55 unit tests passing). Removed superseded `compat/windows/services/winsys/winui/*`.
  - `vendor/wine/dlls/win32u/rustosdrv.c`: built-in PE Wayland display driver (`wl_output`, `xdg_toplevel`/`xdg_popup`/`zxdg_toplevel_decoration_v1`, `wl_shm`, `wl_pointer`/`wl_keyboard` + `key_repeat.h`, `zwp_text_input_v3`). Verified in KVM (`win-ui-test.desktop` logs `rustosdrv: connected output 2880x1800 scale 2`, `rustosdrv: first buffer committed 512x250`, zero display/window errors).
  - Kernel & Wine PE fixes verified:
    - `kernel/compat/src/user/syscall/windows/process_thread.rs`: `nt_create_thread_ex` buffer sized to `teb_size` (4 pages); `write_child_teb` populates `ActivationContextStackPointer`/`FrameListCache` and `StaticUnicodeString` (unblocking `RtlCreateUserThread` under active manifests).
    - `kernel/compat/src/user/syscall/windows/registry.rs` & `nt_dispatch.rs`: `normalize_registry_path` collapses consecutive `\\` and `nt_open_or_create_key` dereferences `SymbolicLinkValue` (fixes `lock_display_devices`).
    - `kernel/compat/src/user/syscall/windows/*.rs`: masked 32-bit/`BOOLEAN` `read_stack_arg` reads; `services/winsrvd` stamps caller `pid`/`tid` in `alloc_user_handle`.
    - `vendor/wine/dlls/win32u/sysparams.c`: `get_text_metr_size` zero-initializes `TEXTMETRICW` with `tmHeight = -1` fallback when `NtGdiGetTextMetricsW` fails without FreeType (fixing `SM_CXMIN`/`SM_CYMIN` stack garbage `6750318`).
    - `vendor/wine/libs/winecrt0/unix_lib.c`, `dlls/crypt32/`, `dlls/opengl32/`, `tools/xtask/src/build/mod.rs`: `get_dispatcher()` falls back to `unix_call_fallback` when `ntdll`'s `__wine_unix_call_dispatcher` is NULL (fixing `winspool.drv` `rip=0` jump); `crypt32`/`opengl32` skip abort on missing unixlib under `__RUSTOS__`; `xtask` tracks `libs/winecrt0` & `unixlib.h`.
    - `formal/contracts.toml` & `docs/ai/formal-contracts.generated.md`: mapped `services/winsrvd/src/{main,handlers}.rs` (`cargo xtask dev-plan`, `cargo xtask formal-contracts check` passing).
- **Verified boundary (`kakaotalk.desktop` KVM):**
  - All Wine/native import DLLs (`CRYPT32.dll`, `opengl32.dll`, `WINSPOOL.DRV`, `Vox.dll`, `Vox3.dll`, etc.) load and initialize; `KakaoTalk.exe` reaches `add_user_atom` (x10) and `get_class_windows` (x7) before hitting an unhandled user `#PF` at `.themida` (`cr2=0x0`, `signal(11)`).
- **Remaining KakaoTalk / WinUI blockers (not implemented in this batch):**
  1. Hardware exception -> `ntdll!KiUserExceptionDispatcher` SEH/VEH delivery (`#PF`/`#UD`/`#BP`/`#GP`): `kernel/executive/src/hal_hooks.rs` / `kernel/hal/src/arch/idt/handlers.rs` immediately retire unhandled Windows user faults (`cr2=0x0` in `.themida` terminates with `SIGSEGV` instead of running SEH/VEH); interrupt-gate delivery also needs full GPR capture + lock-free runtime metadata without taking `ProcessStateLock` under `IF=0`.
  2. `0x7ffe0000` (`KUSER_SHARED_DATA`) sits below `USER_SPACE_BASE = 1<<39` (third-party code bypassing `PEB.SharedData` will fault without MM address-space changes).
  3. TrueType fonts under `RUSTOS_WIN32U_PE` (`init_freetype_lib` returns `NULL`, no text rendering yet); interactive `win-ui-test` IME/input acceptance & Loom proof for `winsrv_wake` & full `formal/verify-all.sh --profile pr` seal remain unrun.

## Chrome link click did nothing (Job page-table budget)

- Symptom: clicking a Google result link in Chrome did nothing. The debugcon
  log shows `linux-fork-procd-refused errno=12` for the Chrome browser process
  (the renderer for the new site is forked from it) with 1.4-2.2 GiB frames
  still free, and `mem-account-kernel` = 0x439d..0x442c (17309..17452) table
  pages for 61 processes, above the Job `PageTable` budget of 16384 pages
  (`min(job pages, RAM)/512 x 8` at 4 GiB). `claim_table` refuses with
  `TableClaim::Quota`, which `clone_user_space_cow` reports as `OutOfFrames`.
- Fix: `loaderd::application_grant::budget_plan` now bills per-process dense
  table frames summed over processes (cap RAM/8). Tests:
  `page_table_budget_*` in `application_jobs.rs`, `budgets_are_unit_costs_*`.
- Not verified: a real Chrome link click after rebuilding the image
  (`cargo xtask build`; the user verifies Chrome). The `OutOfFrames` mapping of
  quota refusals is still ambiguous in logs (quota vs real exhaustion); a
  distinct error variant would touch ~54 sites and was not done. The Chrome
  `/tmp` (TmpFs) ENOSPC lines seen earlier were not reproduced in the current
  log and are untouched.

## KakaoTalk desktop entry (2026-12-06)

- `tools/agent/import-kakaotalk.py` reads the pinned official x64 NSIS installer
  (SHA-256 matches winget `Kakao.KakaoTalk` 26.10.0.5364) as data, writes the
  9,235 installed files into the ignored `apps/kakaotalk/bundle/` and publishes
  the ignored manifest from `RUSTOS.package.toml.example`. A `KakaoTalk` entry
  launches `/apps/kakaotalk/KakaoTalk.exe` (PE32+ x86-64, Themida-protected).
- The installer is an i386 stub, so it cannot be the desktop entry. The loader
  rejects non-AMD64 PE.
- Admission changes made for this (user approved): PE sections may be W|X
  (`admit_image_with_policy(.., WritableExecutable::Allow)`; ELF stays strict),
  PE raw size need not be file-aligned (offset still must), the broker's
  syntactic W|X filter is gone because the Job's execution-memory class now
  decides: `address_space_from_mappings` binds it before mapping (strict Job ->
  EFAULT). Loader maps zero-page runs as one zero-fill entry; the per-prepare
  entry cap rose 4096 -> 16384 (31.5 MB of packed raw data is ~7,700 pages).
- Wine DLL set (user approved "first batch"): `WINE_CORE_DLL_TARGETS` in
  `tools/xtask/src/build/mod.rs` now builds ~60 Wine 11.22 PE DLLs (advapi32,
  sechost, rpcrt4, combase, ole32, oleaut32, shell32, shlwapi, comctl32,
  comdlg32, winmm, bcrypt, crypt32, winhttp, gdiplus, d3d11/dxgi/wined3d/
  opengl32/win32u, secur32, iphlpapi, dnsapi, dsound, mmdevapi, d3d9,
  d3dcompiler_47, setupapi, ... see the list) and staging also registers `.drv`
  and `.cpl`. All build and link; most are loadable only, not functional.
- loaderd fixes found on the way: `DllPath` now starts with the executable's
  directory (Vox3.dll next to KakaoTalk.exe was never found); preload maps only
  startup DLLs (`is_startup_system_dll`) instead of every registry entry, which
  hit `PE_MAX_IMPORT_MODULES = 64` and would have silently dropped DLLs.
- Result (4 vCPU KVM): KakaoTalk.exe loads, resolves its import closure
  (secur32/msdmo/mmdevapi/iphlpapi/bthprops/d3dcompiler_47/d3d9/setupapi... for
  Vox3.dll too) and runs real code for ~0.5 s, then Wine's stub aborts:
  `wine: Call from ... to unimplemented function user32.dll.CharLowerW`
  (NTSTATUS 0x80000100 -> exit(0), the exit code keeps one byte).
- Frontier (user decision 2026-12-07: "delete the simplified one, compatibility
  does not matter now"): the hand-written `winui` user32/gdi32/imm32
  (`user.c`, `gdi.c`, `imm.c`, `.def` files, `WINUI_DLLS`, `build_winui_dlls`)
  is deleted; those files were untracked, so there is no git copy. Wine's own
  user32/gdi32/imm32/win32u are built instead and load, but cannot create a
  window without a window/message server. KakaoTalk.exe stopped at
  `user32.CharLowerW` only because the hand-written user32 was tiny; with Wine's
  user32 that call exists. 4 vCPU KVM with Wine's user32: boot smoke passes and
  KakaoTalk.exe (pid 145) is still alive after the 20 s hold (no exit line),
  i.e. it neither died nor was observed doing anything; whether it is spinning,
  blocked in a stubbed server call or running is not determined.
  Remaining plan: Ring3 `winsrvd` for the ~113 `win32u` server requests, route
  `wine_server_call` to it, then a Wayland user driver reusing `winui/wl.c`
  (see `docs/ai/abi/winui.md`). `apps/windows/win-ui-test` does not run until then.
- `winsrvd` design decision (user, 2026-12-07; NO implementation started):
  queue wake-up uses option A, a kernel NT event. Code facts (read, not run):
  events are `Arc<Win32SyncObject>` in per-process handle tables
  (`win32_objects().sync`), `nt_modify_event`/`current_object` resolve handles in
  the *current* process only, waiters are keyed by object id in
  `WIN32_SYNC_WAITERS`, and a global `WIN32_NAMED_SYNC` registry holds `Weak`
  refs. So a wake from another process or a Ring3 service needs one new kernel
  mechanism: the client publishes its queue event (unnamed) and gets a token;
  a service authorised by owning the winsrvd endpoint (pattern:
  `process_owns_live_service_endpoint`, new `IPC_SERVICE_*` id) signals the
  token through the same signalling code as `nt_modify_event` (refactor it to take
  the object). Dead process = `Weak` upgrade fails = no-op, prune on publish.
  `MsgWaitForMultipleObjects` stays an ordinary NT wait. The open questions listed here (handle model, per-thread
  queue, exit notification) were resolved in `abi/winsrvd.md` section 14.
- Design written 2026-12-07: `docs/ai/abi/winsrvd.md` (nothing built). New finding
  there: Wine 11.22 `win32u` also reads window/queue/desktop state from the
  read-only NT section `\KernelObjects\__wine_session` (seqlock objects), so
  `winsrvd` must publish that section; `nt_open_section` currently ignores
  requested access and returns read-write, which must be fixed for it.
- `winsrvd` implementation (2026-12-07, in progress; nothing committed):
  - Design changed from "service id + endpoint ownership" to connection-derived
    authority (`abi/winsrvd.md` sections 3, 5, 8): no `IPC_SERVICE_*` id, no rootd
    rows. Done and unit-tested: `SYS_RUSTOS_WINSRV_SIGNAL (0x5255_0076)` and
    `WIN32_UI_PUBLISH_EVENT` (kernel token table
    `kernel/compat/src/user/syscall/windows/sync/winsrv_wake.rs`, `modify_event_object`
    refactor of `nt_modify_event`, `local_unix::connected_peer_pid`); the
    `services/winsrvd` skeleton (`startup = desktop`, poll loop, framing, hello,
    every request answered `STATUS_NOT_IMPLEMENTED` and logged once per name
    as `winsrvd: unimplemented request <name> pid= tid=`);
    `tools/agent/gen_winsrv_protocol.py` (offsets from the mingw C layout into
    `services/winsrvd/src/wire/generated.rs`, 308 requests, protocol 979); PE
    `ntdll` `wine_server_call` client in `vendor/wine/dlls/ntdll/loader.c`
    (per-thread connection in the TEB's `GdiTebBatch`, closed in
    `RtlExitUserThread`); `RUSTOS-PATCHES.md` item 13.
  - NOT done: every request handler (state: desktops, windows, classes, queues);
    the private `bind-wake` request and the client `get_msg_queue_handle` shim;
    session shared memory `\KernelObjects\__wine_session` (needs a shared
    read-only memfd view in Windows `NtMapViewOfSection`, which copies today, and
    `nt_open_section` read-only); Loom/Shuttle proof of the token table;
    `formal/verify-all.sh --profile pr`; the `cargo xtask check` wiring of
    `gen_winsrv_protocol.py --check`; the display driver.
  - **Boot evidence (4 vCPU KVM, 2026-12-07):** `winsrvd` listens; neither
    KakaoTalk nor `win-ui-test` ever connects, and `ntdll`'s new first-call log
    never prints. Cause: the image's `win32u.dll` is syscall stubs only
    (`NtUserGetMessage` = `syscall` eax `0x141b`); Wine runs the real window code
    in `win32u.so`, which RustOS does not build. `win-ui-test` ends with
    `message loop failed`. Next decision (user): build `win32u`'s `SOURCES`
    in-process as PE (needs: replacing the syscall stubs, a direct
    `KeUserModeCallback`, no `win32u.so` driver loading, FreeType or no TrueType
    text, a display user driver) versus any alternative. Until then the handlers
    are not worth writing. The `ntdll` debug lines (`rustos_server_log`) are
    temporary.
- Windows app candidates (2026-12-07; web evidence is community/bug-tracker level,
  nothing here was run on RustOS). Order is by prerequisites, not popularity:
  - Test apps: KakaoTalk (in progress; its video playback path is unknown, the
    build has `--without-gstreamer` and no `mfplat`/`quartz`/`winegstreamer`),
    small Win32 apps (7-Zip, Notepad++).
  - Middle, all after `winsrvd`: Photoshop (Wine-Staging 11.1+ patches fix the
    installer's JS/XML handling), Microsoft Office (2016-class first; needs
    COM/RPC service substitutes, `msi`, `dwrite`/`d2d1`, WebView2 for 365),
    PotPlayer (needs audio + video stack, codec supply undecided), Visual Studio
    (needs a .NET runtime; Wine reports show installer and WPF failures).
    Shared prerequisite to design first: Ring3 substitutes for the helper
    processes Wine uses for COM/RPC (`services.exe`, `rpcss`).
  - Later: FL Studio (needs an audio stack; low latency is only a hypothesis).
  - Excluded: Roblox (Hyperion blocks Wine on purpose), kernel anti-cheat
    games, bank security modules. Do not spoof or hide the environment.
  - Not checked: Hancom Hangul, Netmarble Yut Nori service form, desktop
    usage ranking (no public PC-app statistics were found).
- Method that found each blocker: temporary kernel logging of failed
  `NtOpenFile`/`NtCreateFile` paths, `NtTerminateProcess` status, the last 48
  NT syscalls, and the text of small `NtWriteFile` calls (Wine stderr went to
  handle 0x10000003). All removed; re-add when the next Windows app fails.
- Wine `ERR` text is not visible in debugcon without that mirror.
- Not verified: that the app starts. Desktop discovery only.

## Kernel heap hardening (2026-12-06, see `docs/ai/kernel-heap-hardening.md`)

- Done: zero-invariant class blocks (zero at free and on leaving the buddy),
  write-after-free check on reuse, slack-overflow check at free, buddy-span tail
  canary, randomized reuse window (per-CPU boot-seeded), rejected frees and
  corruption panic, OOM panic prints heap/span/tracker census.
- Verified: `kernel-mm` tests (231), `cargo xtask check`, 1-vCPU `kvm-smoke`,
  4-vCPU Chrome launch hold 120 s: no `heap corruption`/`heap violation`/panic
  in the debugcon log. Idle Chrome boot: `mem-account-heap-spans` = 5575 live
  spans at 35 s, 5585 at 86 s (stable, tracker 65,536 slots).
- Not verified: IPC/perf cost of scrub + verify per alloc/free; a heavy Chrome
  session (the crash had >65k live spans under Discord) - read
  `mem-account-heap-spans` there to separate load from leak.
- Not done: KFENCE-style sampled guard-page pool, typed caches, buddy
  out-of-line metadata, per-Job heap charge / allocation-failure policy.

## Kernel panic: heap tracker overflow (live Chrome/Discord session)

- Symptom: `heap violation: tracker-overflow ... occupied=1000 empty=0` then
  `[PANIC] kernel heap allocation failed: size=4096, align=1` and a nested
  panic (hex: one provenance shard holding all 4096 slots; the table capped the
  kernel at 65,536 live heap allocations total).
- Fix: `kernel/mm/src/memory/heap/tracker.rs` shards now grow (double at half
  load, rehash into a block from `HeapCore::grow_tracker`, retired block freed
  to the backend). The proven fixed-size core is unchanged for the inline table
  (`lane_mm2` exhaustive tracker proof re-run: ok). New telemetry milestone
  `mem-account-heap-spans` (live heap spans, table slots) next to
  `mem-account-heap`.
- Tests: `a_crowded_tracker_grows_*`, `growing_a_shard_*`,
  `a_refused_table_block_*` in `heap.rs`.
- Unverified: real Chrome rerun (needs `cargo xtask build`); Kani harness
  `mm2-heap-hash` not re-run (hash const fn untouched); whether 65k live spans
  is a leak or legitimate load is unknown - read `mem-account-heap-spans` on
  the next low-memory run (growth would otherwise just move the ceiling).

## Chrome Hangul input (text-input-v3 input method)

- Chrome has no way to compose Hangul from raw keys; it needs an input method.
  uiserver now advertises `zwp_text_input_manager_v3` and is the input method:
  `wayland/text_input.rs` is language-neutral protocol/routing behind an
  `Engine` trait, `wayland/hangul.rs` is the dubeolsik engine (Hangul key,
  evdev 122, toggles it). Contract: `docs/ai/abi/input-console-device.md`.
  Chrome needs `--enable-wayland-ime` (added to the `.example` and the local
  private manifest).
- Bug fixed after the first version: every `commit` request reset the
  composition, but clients send a bare `commit` after each edit, so each key
  restarted the syllable and overwrote the previous one. It now resets only
  when text input is enabled/disabled (regression test
  `text_input_commits_that_only_publish_state_keep_the_composition`).
- Held jamo keys never reached the client, so nothing repeated; the
  compositor now repeats a consumed key itself (`ime_repeat_tick`, input timer
  in `next_input_timer`).
- The Win32 backend no longer has its own composer: `winui/hangul.{c,h}`,
  `hangul_test.c`, the F2 fallback and the per-window mode are deleted; `wl.c`
  binds text-input and `user.c` turns `done` into `WM_CHAR`/`WM_IME_*`.
  Known edge: a commit's `WM_CHAR` is queued when the event arrives while a
  key's `WM_CHAR` is produced later by `TranslateMessage`, so very fast typing
  could reorder a commit against a following key's character.
- Verified: composer + wire-level uiserver tests (407 pass), `cargo xtask
  check`, `cargo xtask build`, and a 1-vCPU KVM run with virtual HID where the
  real PE client received 한 and 글 through text-input (evdev 122 toggle, back
  to Latin, close). NOT verified: real Chrome (the user runs it). After
  editing an app manifest run `cargo xtask build`; `kvm-run` does not rebuild.
- Not done, deliberately: `zwp_input_method_v2` (no external engine exists to
  plug in, so it would be untestable scaffolding); non-Hangul engines;
  selectable/host-forwarded XKB layouts (the compositor serves one built-in US
  keymap; `ui.conf` is loaded late, so the layout needs its own design for
  where the keymap is chosen and how the host layout reaches the guest).

## Korean keyboard command routing

- The installed host GTK viewer now uses the active host GDK keymap for
  Hangul/Hanja symbols, preserving physical codes for ordinary keys and the
  original mapping through release. The development host uses KDE `kr104`.
  Viewer rebuilt with `tools/build-cloud-hypervisor.sh --display-only`; VMM
  and Linux DVM artifacts were reused.
- Native evdev 122/123 round-trip through inputd and uiserver without Alt/Ctrl
  modifiers. Host XKB `us`/`kr104` checks, keyboard/inputd/Wayland tests and
  1-vCPU KVM smoke passed. Virtual HID 122 (not F2) switched WinUI to Korean,
  committed `한글`, and switched it back to Latin. The exact physical key
  press was not witnessed; this is not a system-wide Korean IME.

## Win32 held-key repeat

- Win32 GUI consumes `wl_keyboard.repeat_info` and uses a monotonic receive
  deadline on the existing Unix socket transport. The focused GUI thread
  synthesizes repeated `WM_KEYDOWN`/`WM_CHAR` without replaying key-up or
  toggle messages. Release, focus loss and window/device teardown cancel it.
- Host repeat-state regression and 1-vCPU boot passed. The interactive
  virtual-HID probe sent a short `a` tap, one held `a` down/up pair, and a
  held F2 before `한글`: tap did not repeat, hold produced repeats after
  the initial delay, release stopped them, Hangul and close still worked.
  This is not physical keyboard evidence.

## Win32 VA placement and startup latency

- The Win32 gap finder had scanned from 4 GiB up to RustOS's 512-GiB user
  base for every image, NLS or heap mapping. It now searches only the admitted
  aperture, preserving 64-KiB alignment and first fit while skipping exact
  reservation and mapped-leaf conflicts. The same bound applies top-down.
- Matched 1-vCPU `win-ui-test.desktop` KVM smoke with PE startup profiling:
  process-launched to Wayland connection 1,314 ms → 30 ms; 13 PE/NLS mapping
  calls 962 ms → 5 ms total. Both reached the first buffer release. Focused
  VA search tests passed. Raw diagnostics are under `build/winui-launch-profile/`.
  This is not a KakaoTalk startup measurement and does not change key repeat.

## Win32 software UI / KakaoTalk prerequisite

- `compat/windows/services/winsys/winui/` stages real PE64 USER32/GDI32/IMM32
  subsets. They use Wayland SHM via the ordinary Windows-personality Unix-fd
  transport, not the private display hardware interface. The signed image
  has a non-console, non-autostart **win ui test** shortcut. Owner contract:
  `docs/ai/abi/winui.md`.
- The 1-vCPU KVM smoke reached the catalog launch and compositor `wl_buffer`
  release. A separate virtual-HID run clicked the actual shortcut, observed
  blue-to-green GDI output in DVM screendumps, composed `한글`, and closed with
  Escape. `build/winui-evidence/` holds screenshots. Do not treat injected HID
  as physical-device validation. Native Hangul regression and workspace check
  passed; no formal PR seal or KakaoTalk execution.
- The Wayland title renderer currently rasterizes ASCII only
  (`services/uiserver/src/glyph_atlas.rs`, `font.rs`); the test prints exact
  UTF-16 code units instead of indistinguishable `?` glyphs. Rendering Korean
  text inside apps still needs a real GDI font path. Fix compositor Unicode
  fallback separately with a bounded non-ASCII cache, not unbounded glyph
  rasterization on the display loop. Actual KakaoTalk PE bitness and imports
  have not yet been inspected.

## AVX-512 / XCR0 correction

- The BSP now installs XCR0 bits 5–7 together when CPUID advertises AVX512F;
  APs enforce the same advertisement, mask and XSAVE layout. Wide kernel SIMD
  preserves YMM/ZMM/opmask, and opt-in register IPC clears them before returning.
  The host hardware test and two-vCPU KVM smoke passed (`simd-profile`
  arg0 `0xf`, register IPC `ipcbench` result and end). The guest preflight
  exercised ordinary syscall/sleep/full-page memfd copy preservation and IPC
  sanitization. The PR formal seal was not run. This is not evidence that
  AVX-512 caused the unidentified tetr.io WebGL #UD.
- Separate, pre-existing Linux ABI gap: `kernel/compat/src/user/syscall/linux/support.rs`
  writes `fpstate: 0` in `frame_to_linux_sigcontext`, and `syscall_linux_rt_sigreturn`
  restores only GPRs, flags and signal metadata. A signal handler can therefore
  clobber live FP/vector state under every SIMD profile, not just AVX-512. The fix
  needs a Linux-compatible, bounded signal-frame XSAVE extension, alt-stack
  sizing and validated restore of untrusted userspace state; it is not part of
  the instruction-enablement change.

## Wave-3 integration close-out (2026-12-05, baseline `4dbf4f6b`, uncommitted)

- Wave-3 lanes (resident custody audit, phys refill transfer, DVM block
  ticket, VFS dirty identity, pager completion custody) are merged into the
  primary tree. Fixed while closing: a no-op `//!` rule in
  `ring-proofs.d/vfs_dirty_identity.tsv` that broke the ring-proof build, stale
  `loom-proof-kernel` paths in `formal/vfs-clean-cache-audit.md`
  (`phys-refill-audit.md` moved to `ring-proof-kernel/phys_refill_evidence.md`),
  and a runtimed test race (`volume_ready::WORD` was process-global; it is now
  thread-local under `cfg(test)` only). A second runtimed race: the ingress
  tests sampled `Wake::notifications()` right after `recv`, but hand-over queues
  first and notifies second (the documented order), so CI runners with 1-2 CPUs
  read 0; they now use `Harness::wait_for_wakes`. After both fixes
  `cargo test -p runtimed --locked` passes 198 and 36 runs pinned to 1/2/4 CPUs
  plus a `--test-threads` 2/8/32 matrix on 1 CPU show 0 failures (was ~3/8).
- Verified: `cargo xtask check`; serial ring-proof suite 520 tests + 1 doctest;
  native tests for compat, io-manager, mm, ps, svc-runtime, syscalld,
  uiserver, vfsd, netd, initd, runtimed (5 parallel runs), `cargo host-test`;
  registry/SMP/dispatch/contract checks; PR-profile mutation lane 80/80 killed.
- Not verified: PR seal (blocked), KVM smoke, Kani lane, nightly mutation audit.
- Blocker (pre-existing at HEAD, kernel_vfs/mod.rs untouched): the
  `formal/check-kernel-policy-boundary.sh` `/dev` guard fails because
  `kernel/compat/src/user/syscall/linux/kernel_vfs/mod.rs` (lines ~766, 788, 1803, 1838) classifies
  `/dev/*` by path. Fix is a VFS policy move to vfsd and needs namespace and
  bootstrap verification; do not bypass the guard.
- Unproven race candidate (source-level only, from the phys-refill note): a
  duplicate cache release can claim a central-free frame's cached bit and clear
  it late while a refill marks the same frame used and cached. Needs a proof or
  fix in `kernel/mm/src/memory/phys/frame_cache.rs`.
- `cargo fmt --check` fails repo-wide (834 files); not addressed.
- KVM interactive panic 2026-12-05 23:52 (`build/kvm/rustos-debugcon.log`, ~636 s
  into a Chrome session): `cpu_local.rs:654` "one task has duplicate
  current/transition owners". The assert predates this work (`7d0cd016`). The
  per-CPU owner scan is not atomic, so a task migrating from a lower to a higher
  CPU index (transition clear, then current publish on the other CPU) can be seen
  as stale Transition on one CPU and fresh Current on the other. Fixed by
  re-scanning up to 8 passes before fail-stopping
  (`task_execution_owner_in`/`scan_task_execution_owner`); regression test
  `a_task_migrating_between_cpu_reads_is_not_a_duplicate_owner` fails with one
  pass. Not reproduced in KVM; a true double owner would still persist and panic.

- Chrome browser crash 2026-12-06 00:07 (same KVM run family): pid 160 tid 160
  `!EX:03` (int3) at `rip=0x88a3ce9c83`. Image base `0x8897800000` (2 MiB-aligned
  ASLR; only candidate whose preceding bytes are `cc 0f 0b`), image vaddr
  `0xc4e9c83`, stripped Chrome `apps/chrome/bundle/chrome`. The site is a
  `read(fd, buf, 2)` wrapper that `IMMEDIATE_CRASH`es when the read returns 0 or an
  errno other than EINTR (a wake-up fd read). Root cause NOT yet known: errno and fd are
  not logged. Memory pressure milestones (`pager-pressure-fault-frame-reserve-empty`)
  preceded it; pid 317's later `#PF` (`pager-user-fault-vma-rejected`) came 2 ms after
  and looks like teardown fallout. Added a bounded diagnostic
  `linux-read2-nonpositive` (arg0 = fd<<32 | result, arg1 = pid<<32 | tid) in
  `kernel/compat/src/user/syscall/linux/error_ops.rs::note_short_read_failure`; remove it once the
  cause is fixed. Rerun Chrome and read that milestone before changing any fix.
- Second Chrome repro (00:25): same pid 160 tid 160 `!EX:03`, but at image vaddr
  `0xc4e9817` (base `0x8dba400000`): `clock_gettime(CLOCK_MONOTONIC)` returned nonzero
  and `TimeTicks::Now` `IMMEDIATE_CRASH`ed. `linux-read2-nonpositive` did not fire, so
  that crash is not the read one. Both crashes are a failed syscall on the browser main
  thread that writes a stack buffer. Hypothesis (unproven): `usermem::write_current_user_bytes`
  fails when `populate_anonymous_ranges` spins 256 times on `Retry`/`NoMemory`
  (`OutOfFrames`) instead of waiting for frames. Added `linux-clock-gettime-failed`
  (arg0 = clock<<56 | copyout_started<<48 | AddressSpaceError code<<40 | errno,
  arg1 = ptr; code 9 = OutOfFrames, 6 = NotMapped) plus `-id` (pid<<32|tid). Both
  diagnostics are no-ops under `cfg(test)` (they SIGSEGV host tests otherwise).

- Chrome crashes #3/#4 (2026-12-06, pid 160 and pid 382, both main thread, `!EX:03`,
  same site `0xc4e9817` = `clock_gettime(CLOCK_MONOTONIC)` != 0). Neither
  `linux-clock-gettime-failed` nor `linux-read2-nonpositive` fired, so the handler never
  ran or never failed. Root cause found by reading the dispatcher: a signal taken at
  syscall *entry* (`deliver_pending_signals_if_needed` in `dispatch_linux_syscall`, the
  register-IPC fast entry in `linux.rs`) saved `frame.rax` = the syscall *number* as the
  interrupted call's result and the call never ran, so `sigreturn` resumed after the
  `syscall` instruction with `rax` = number: `read` -> 0 (EOF), `write` -> 1,
  `clock_gettime` -> 228. That also explains the first (read-wrapper) crash. Fix:
  `support.rs::deliver_pending_signals_before_syscall` rewinds `user_rip` by the 2-byte
  `syscall` instruction (rax stays the number) so the handler returns into the call and it
  re-executes, as Linux restarts a call interrupted before it started; the parked
  register-IPC completion (`ipc_ops/registers.rs`) now uses
  `complete_syscall_with_signals` so its signal frame saves the result. Unverified in KVM:
  the unit test covers the saved context only, not the helper (it needs a live thread
  identity). Rerun Chrome; if it holds, remove the two diagnostics above.
- Static fix for the Chrome main-thread syscall failures (unverified in KVM): (1)
  `usermem::PopulateRetryBackoff` replaces the 256-spin cap in
  `populate_anonymous_ranges` and `mm_query_ops::populate_resident`; `Retry` (VMA writer
  or frame-shortage grace window) now yields up to 2 s outside raw locks, instead of
  failing a valid copy-out with ENOMEM. (2) `published_live_process_identity` rereads
  on a seqlock mismatch instead of returning `None`. (3) New
  `published_pinned_process_identity` waits out a revoke window for the running
  task's own process (used by `with_own_visible_state` and
  `with_own_exact_visible_state`); `with_current_user_copy_mm` now uses
  `live_process_identity` (locked fallback) since it holds nothing. Tests:
  `a_pinned_identity_read_waits_out_a_revoke_window` fails with a single read.
  Still do: rerun Chrome; the two diagnostics stay in until a clean run.

- WebGL attempt 2026-12-06 (reverted): adding `--enable-unsafe-swiftshader
  --ignore-gpu-blocklist` made the GPU process (pids 207, 484) die twice with a user `#UD`
  at the same rip `0xc80cbd1c07`, then `linux-fork-procd-refused errno=12` (ENOMEM) made
  the zygote (pid 180) fail to fork a renderer and die on int3 (`0x8c35280e39`, image
  vaddr `0x4c80e39`, base `0x8c30600000`). New tab then did nothing. Flags removed from
  both manifests. Added `user #UD code at rip: [..16 bytes..]` to
  `kernel/hal/src/arch/idt/handlers.rs` to name the instruction next time. Open
  questions: which instruction (SwiftShader JIT vs XCR0/CPUID mismatch; the kernel only
  enables x87/SSE/AVX/AVX2 state), and whether GPU-process deaths leak frames (6 GiB VM).
  Also seen: `ssl handshake failed net_error -100` in the network service (pid 239).

## Loom/Shuttle continuation (baseline `4dbf4f6b`)

- User reauthorized the full remaining defensive audit with GPT-6.1 Terra
  High. Seventeen lanes launched from clean `4dbf4f6b` via workflow
  `96092fe2-6da9-4ccb-9ef2-7adad65ca6f2`; wake-retry was resumed as
  `eec4f33a-db28-4b11-a9bb-210f22ae592c` after clarifying that proof harness
  changes are in scope.
- Parent retargeted the previous PR-blocking retirement ACK source rule to
  check both caller locking/watermark order and the extracted generation,
  exact effects, and producer checks. SMP source conformance passed (6,214
  checks). `formal/selftest.sh` now reaches the existing `/dev` policy guard
  and stops there. No bypass or PR seal.
- Integrated initial native regressions for frame-cache, heap, and DVM
  block ticket reuse plus reviewed defensive changes in stack fault
  classification, preinstall DVM IRQ handling, and clean-cache retirement.
  Integrated native tests passed: stack (3), frame-cache (13), heap (16),
  io-manager (92), clean-cache (7). These are not Loom/Shuttle closure
  of the real cache/allocator, foreign-stack lifetime, or display peer
  publication paths. Netd retirement now separates retry-owned TX bytes
  from committed shutdown intent, after rejecting an early draft that closed
  asynchronously after a failed retire. Integrated netd tests: 142 passed,
  one ignored; broker failures were injected via a production call seam,
  not exercised via the kernel broker or modeled shared ring.
- Bounded production-source procd SLOW queue, service heartbeat startup,
  and device-buffer mapping admission/reclaim witnesses were integrated.
  The initial procd native run omitted `host-test`; the correct
  native entry passed (2), as did heartbeat (4). Device-buffer provider ACK,
  physical DMA, and TLB completion remain harness actions.
- First continuation workflow integrated 342 proofs across 119 sources,
  adding real bank role transfer, task publication, wake-retry queue,
  DVM network TX/lease, host-backed runtime allocator and pager grant
  take/cancel, in addition to the above. Native checks and targeted suites
  passed. These do not execute TurnCell non-atomic custody, full scheduler
  retry/IPC path, PTE fault completion, DVM reset or actual IRQ/DMA. Serial
  ring-proof suite passed 474 tests and one doctest. Signed 2-vCPU virtual
  DVM GUI/network/storage/input smoke passed without a PR seal; three
  advisory boot deadlines were exceeded (terminal 5,794 ms), so no timing
  acceptance claim. Four bank/retry implementation mutants were killed.
- Eleven further lanes started via `b07a6bc5-c40e-421a-92c1-92c89886a3d4`
  for upper transitions. Provider accounting scope was clarified and resumed
  in `0ec025c0-2afa-4437-ab13-3f9a2f55b42a`. The resident IPC lane returned
  no implementation: `ps2.tsv` deliberately removes the owner-transition
  hook, so it cannot establish the actual resident CAS/payload invariant.
- The second continuation workflow completed. Integrated preemption parking,
  process-state wait order/real slab queue (Shuttle SC lane), funding interval,
  DVM input admission, initd child queue, Wayland snapshot custody, netd poll
  batch, syscalld file-map, runtimed exit ledger, and rootd billing witnesses.
  The combined batch passed 506 tests and one doctest before the separate
  initd recheck, four focused moved-anchor mutants were killed, and static
  source conformance passed (including its native relay witnesses). A
  minimal flag set-versus-take witness reproduces the earlier Loom-only
  discrepancy; the revised RMW publication passed both backends. This does
  not establish an old-code runtime failure. Final serial rerun passed 508
  tests and one doctest (360 proof entries); initd native passed 53 tests.
  Upper-batch signed 2-vCPU virtual DVM boot passed (`interactive-boot`
  terminal 814 ms); still no PR seal or hardware race evidence. No full update to the actual
  IPC owner CAS and resident cell, frame-cache allocator, stack fault/reuse,
  DVM peer publication or dirty-page restart reconstruction was completed.
- Third continuation workflow `a246f5a4-8a20-4b74-a4b7-0b26934caf12` has
  five isolated lanes for real resident-cell custody, central frame/cache
  transfers, DVM ticket custody, exact dirty backing, and pager completion.
  No third-wave evidence is integrated yet. A fresh PR gate passed the
  updated SMP source checks (6,296) and stopped at the unchanged `/dev`
  policy guard. Do not bypass the guard; a VFS policy move needs separate
  verification of namespace and bootstrap semantics.

## Loom/Shuttle integration audit (baseline `b5cfb041`)

- Audit requested for scheduler, MM, HAL/synchronization, DVM/IPC and user
  services. Thirteen GPT-6.1 Terra High lanes are working in isolated
  worktrees; parent workflow `ce8e8641-a673-49ad-ba16-4b04c999a452`.
  The primary checkout already had eight unrelated modified files; preserve
  them. No commit or push was authorized.
- Baseline registry closure (81 sources, 277 proofs) and triangle structural
  validation (45 scenarios, 8 litmus entries; no model execution) passed.
  The ring-proof test crate failed to compile: the retargeted frame-descriptor API reached a
  missing host `phys::irq_safe` shim. Restored the production non-boot
  behavior in `formal/ring-proof-kernel/src/lane_lf_shim.rs`; this is a
  harness repair, not a kernel fix or proof of local IRQ exclusion. With
  the shim, offline `cargo test --manifest-path formal/ring-proof-kernel/Cargo.toml`
  passed 351 tests and one compile-fail doctest. Kani was not run.
- First wave integrated all 13 lane patches: 89 sources and 299 registered
  proofs; serial combined suite passed 394 tests + one compile-fail doctest.
  `cargo xtask check` and focused native VFS, Wayland, storaged, DVM block
  and pager-policy tests passed. Follow-up full-query pager witnesses passed
  both backends (300 registered proofs); static source conformance passed.
  The pre-existing ambiguous wake-retry mutation anchor now names the exact
  dispatch branch and the focused mutation was killed (1/1). The four
  production repairs are described in [ring-proofs](ring-proofs.md). No
  KVM/DMA evidence or PR seal.
- Second wave `9f43d2e2-e81d-4d31-be2b-1ff4e38235ba` patches are integrated:
  registered witnesses now cover bounded pair payload, SIMD under modeled
  serialization, deferred reply, KernelWaitLock handoff, VFS bulk slot and
  completion-pool transitions. Frame cache contributed a native regression,
  not a Loom/Shuttle proof. The second-wave native checks and signed 1-vCPU
  storage-DVM smoke passed (`storage-boot` terminal 439 ms); this is boot
  and transport evidence, not an IRQ race or DMA-lifetime proof. The
  post-integration model run passed 412 tests and one doctest (before the
  last bulk slot API hardening; four focused Loom/Shuttle and nine native
  bulk tests passed afterward).
- Third wave `a4f480a4-8c76-4e79-abdc-0afeb73c4649` integrated bounded
  affinity, bank/turn-word, display-waiter, waitset, and snapshot startup
  witnesses (317 ring-proof entries plus three display tests per backend
  in separate crates). The waitset multiplicity mismatch is the fifth
  confirmed product defect; snapshot startup is hardened, but current
  callers share a single receive owner. Combined verification is pending.
  Frame-cache
  follow-up found a candidate involving a duplicate raw-address free racing
  refill (`phys/frame_cache.rs::release_to_cache` claims the cached bit,
  `phys.rs::take_frames_for_cache_locked` ignores a previous claim). No
  witness established reachability from valid owners. Model it with the
  real bitmap and distinguish half-published refill from stale raw-address
  reuse, which cannot be rejected by an address-only API after reallocation.
- Stack lifetime follow-up: `kernel_stack.rs` observes `SLOT_ACTIVE` before
  allocating a backing frame and updating the PTE. Drop independently sets
  `SLOT_RECLAIMING`, clears mappings, shoots down and recycles the freelist
  slot. Reaper seals exclude legitimate scheduler readers/pins, but the
  kernel page-fault hook sees only CR2; foreign-stack access custody was not
  fully audited. This is not a demonstrated reachable bug. Verify the
  upstream pin/custody contract first; if reachable, defer reclamation until
  the last fault loan leaves rather than assuming Drop can safely wait.
- Wake-retry follow-up ran native tests but withdrew a modeled schedule not
  shown reachable under local IRQ exclusion. Runtime allocator follow-up
  injects only the mapping callback and adds native regressions for
  concurrent growth and failed/moving realloc; all 14 focused native
  allocator tests passed, with no Loom/Shuttle evidence.
- Fourth wave `a64a7565-58cb-44fe-9609-5f80bbd74b7a` integrated through
  108 sources and 328 registered proofs. Serial suite passed 447 tests +
  one doctest. Native placement/funding, cleanup executor, netd replay,
  runtimed progress and waitset tests passed. Display peer/install races
  remain candidates, documented in `formal/ring-proof-kernel/dvm_peer_audit.md`.
  Native placement witnesses were integrated; the worker's standalone
  projection assumed an exact receipt and was not registered as proof.
- Sixth confirmed product defect: orphaned dirty pages could be ACKed after
  vfsd restart without being written. Refuse batches with unknown live
  targets and reject short writes before ACK; quarantine `/data` if the
  initial drain fails, without falling back to the boot filesystem. Native
  dirty-focused (2) and mount-table (15) tests and workspace check passed.
  Generation-bound restart reconstruction and live recovery were not done;
  see `formal/vfs-clean-cache-audit.md`.
- Full `formal/selftest.sh` stops at the pre-existing `/dev` classifier
  policy violation (`kernel/compat/src/user/syscall/linux/kernel_vfs/mod.rs`,
  unchanged from `b5cfb041`). No PR seal; no hardware IRQ/DMA race evidence.

## Delegated VFS description custody (2026-12-05)

- Normal remote OPENAT and final CLOSE now use a rootd-delegated VFS custody
  syscall, not foreground rootd IPC. Charge + full record, and tombstone +
  exact refund, commit under the process table; compat clears terminal
  receipts only after confirming CLOSE. vfsd scans live records on restart
  but retains the previous fail-closed storage binding semantics. Inotify
  and pinned-object reopen remain on the legacy path. Short OPEN/CLOSE
  requests also fit the inline IPC frame. See
  [owner contract](abi/vfs-cursor-checkpoint.md#delegated-description-custody).
- vfsd now reuses `DrainCursor` to skip empty lifecycle drains under the
  existing sequence/short-batch contract, and reads reply fields from the
  installed handle instead of cloning it. Signed controls: enable all three
  `RUSTOS_VFS_LEGACY_CHECKPOINT=1`, `RUSTOS_VFS_PADDED_OPEN_CLOSE=1`, and
  `RUSTOS_VFS_POLL_LIFECYCLE=1` to reproduce the final comparison.
- [Final signed 1-vCPU B3/A3/B4/A4](../../build/bench-vfs-delegated/results-notify.md)
  used the same source, staged `ipcbench` ELF, remote executable fixture and
  2,000 samples per probe. Raw OPEN p50 **42.810–44.724 → 7.163–7.424 µs**,
  p99 **106.860–136.906 → 40.346–60.474 µs**. Final CLOSE p50
  **35.787–38.803 → 4.348–4.478 µs**, p99 **115.997–124.653 → 4.719–6.152 µs**.
  Adjacent-pair p50 speedups ~6.0× OPEN, 8.0–8.9× CLOSE: CLOSE met the absolute
  6 µs goal, OPEN did not, and neither reached 10× against this control.
  [Separate first-candidate profile](../../build/bench-vfs-delegated/profile-phases.txt)
  joined 119 exact OPENs without a rootd span; dispatch-to-reply was 2.625 µs
  p50 and return to compat 1.493 µs p50. Diagnose the remaining provider and
  caller handoff before changing more policy or framing.
- Workspace check, scoped native tests, 1,594 source witnesses registered
  (static conformance passed), and `VfsDelegatedDescription` TLC (303,030
  distinct states) passed. The final signed 2-vCPU Chrome probe passed with
  50% host CPU pressure (compatibility, not loaded latency evidence). No
  real vfsd crash/reply-loss injection was performed. The pre-existing `/dev`
  policy-boundary guard still stops `formal/selftest.sh`; no PR seal.

## Correlated VFS control timing and ACK batching (2026-12-05)

- The 10× target for the existing remote `abi_open` / final `abi_close`
  workload is roughly 6 µs p50, without repackaging its executable into the
  local immutable catalog or relaxing final-close semantics. The old mixed
  medians did not identify each call's missing time. `RUSTOS_VFS_CONTROL_PROFILE=1`
  now joins exact description IDs across compat, vfsd and rootd on the guest's
  monotonic clock. `tools/bench/vfs-turns.py` rejects incomplete/ambiguous turns
  and runs without the timing profile remain the latency acceptance evidence.
- [Correlated control](../../build/bench-vfs-10x/phase-A.txt), 123 OPEN / 121
  CLOSE complete turns of the identified `ipcbench` process: OPEN rootd work
  before reply 10.68 µs p50, vfsd before its root call 8.04 µs. CLOSE visibility
  ACK 45.16 µs p50 at the 256-entry high-water mark (20 turns), 2.66 µs below
  it (101 turns). These are diagnostics under sampling; transport intervals
  include delivery, ingress and handoff, not exclusively scheduler time.
- Added a bounded batch of confirmed final-CLOSE visibility ACKs, not a
  deferred CLOSE. The kernel retains the exact FIFO receipts until it has
  validated the returned mask, vfsd matches each operation ID to its own
  tombstone, and rootd journals each accepted proof before acknowledging that
  bit. Policy, quotas, retry rights and source ordering are unchanged. In the
  [16-receipt ABAB](../../build/bench-vfs-10x/results-abab.md), CLOSE p50 fell
  61.79–63.32 → 33.24–34.61 µs but p99 grew 135.70–224.37 →
  430.42–542.95 µs. All 124 joined CLOSE turns in the batched profile were
  below the high-water mark. The retained configuration batches at backlog ≥8
  with at most four receipts per turn. [Final same-source/ELF cohort](../../build/bench-vfs-10x/results-final.md):
  scalar A3 → candidate C1/C2, OPEN p50 55.75 → 44.08–44.09 µs, p99
  153.39 → 133.14–163.21 µs; CLOSE p50 61.10 → 38.84–40.16 µs, p99
  140.22 → 119.73–143.88 µs. No tail outliers removed; no complete latency
  target or 10× claim. `RUSTOS_VFS_CLOSE_ACK_SCALAR=1` remains the control.
  Workspace check, kernel-compat/vfsd/rootd/user-ABI native tests, registry
  and static source conformance (1592 witnesses, 161 models) passed. The final
  signed 2-vCPU Chrome compatibility smoke passed under 50% host CPU pressure;
  the timing comparisons are the unloaded 1-vCPU cohort, not a loaded claim.
- The measured OPEN bottleneck is structural: even before caller handoff,
  rootd's measured work alone exceeds the 10× target. To continue toward it,
  design a positive, revocable provider grant for bounded exact-Job credits
  and provider-side durable publication/replay. Removing the nested root
  interval on each joined batched-profile invocation still leaves 25.76 µs
  OPEN p50; for CLOSE, excluding both nested root and visibility ACK leaves
  17.91 µs. These are observed residuals (diagnostic overhead included), not a
  prediction of speed after deleting the work. The remaining vfsd/app turn
  needs its own optimization. Do not gain speed by granting credits without quota custody,
  dropping recovery under a lost reply, changing the benchmark path, or using
  profile samples as production latency evidence.

## Remote syscall follow-up (2026-12-04)

- Resumed the local performance batch and then targeted the largest measured
  gaps: remote VFS open/final close and metadata. A scoped `GET_PROCESS`
  JobPolicy query now takes the sender's exact binding and ceiling in one
  kernel call with existing descriptor rights. Rootd uses one fresh snapshot
  and requires both grants/bits before a fused billing/checkpoint turn; quota,
  journal append ordering, ACK custody, and restart behavior are unchanged.
  Compat opts in to exact-size remote stat/access/readlink/lock replies; old
  requesters still receive the padded frame.
- Restored the required futex WAKE lock even on an empty table: another mm can
  be inside WAIT's compare/insert critical section with no advertised waiter.
  Supersedes the `FUTEX_TOTAL_WAITERS` optimization below. Connected AF_UNIX
  moves owned payloads safely and bounds recycled scratch to 256 bytes; larger
  payloads do not outlive their queue charge. Neither change moves policy.
- [Two before/two after signed 1-vCPU runs](../../build/bench-syscall-resume/results.md)
  with identical `ipcbench` ELF: p50 `fstat` 6.16–6.25 → 4.72–4.76 µs,
  `stat` 6.81–7.07 → 5.30 µs, `flock` 7.77–7.84 → 6.26–6.35 µs,
  final `close` 65.37–65.87 → 58.85–59.60 µs; `open` 54.03–59.98 →
  58.68–59.54 µs (overlap; no caller-visible win). RustOS CPUID p50
  0.932 → 0.922 µs; historical same-ELF Linux/CH CPUID 0.812 µs, so
  Linux values are raw reference only. Mixed-control profiling saw the
  `vfsd → rootd` open span p50 21.01 → 16.31 µs and close span
  14.98 → 10.61 µs. These are different cohorts, not subtractions from
  isolated syscall timings.
- The signed `core_abi`, `core_chrome`, `core_lifecycle`, `core_memory`,
  `core_data` (retry), 8-vCPU `core_scheduler`, opt-in JobPolicy, Chrome and
  8-vCPU local-fd proofs completed. Do not interpret collection as tail-target
  acceptance. The first `core_data` produced all samples but failed independent
  boot acceptance: the Linux DVM serial stream interleaved its block-ready
  line into the GPU-ready record (`dvm-gpu-ready=false`). The QMP/HMP-based
  failure snapshot was partial because Cloud Hypervisor has no QMP monitor
  socket here. Keep the archived failed run; a separate DVM/harness fix needs
  an uninterleavable readiness record and backend-aware diagnostics, not a
  relaxed parser or acceptance on the benchmark end marker alone.
- Workspace check, native tests, formal registry and static source witnesses
  passed; four targeted TLC models passed (JobPolicy, futex, pager VMA
  publication and VFS recovery). The post-benchmark cleanup registers VFS
  recovery's already-configured temporal properties without dropping them
  and removes unused pre-direct-MM/syscalld helpers. Workspace check, compat
  tests (617), static source witnesses (1592), VFS TLC and the signed 1-vCPU
  Chrome compatibility probe passed again on that cleanup.
  `formal/selftest.sh` still fails at the independent Ring-0 policy guard:
  unchanged `kernel_vfs/mod.rs` (HEAD `88939ae3`) classifies `/dev` and
  `/dev/shm` by pathname. The guard was not weakened. Resolving it requires a
  separate namespace-ownership change (provider-issued grants, not scattered
  literal exceptions); no PR seal is claimed.
- Outstanding performance: caller-visible cold OPEN, final-close replay
  compaction, `fork`/`exec`/thread lifecycle and futex/pipe/socket handoff
  tails. The 8-vCPU `wake_to_run_futex` p50 was 17.14 µs and p99 96.31 µs;
  do not trade compare-and-register correctness for the previous 15.86 µs
  p50. A rootd IPC reduction beyond this batch needs replay-safe bounded
  credits and record publication, not bypassing the quota/journal.
- MM concurrency audit item left outside this batch: `madvise_discard_range`
  derives anonymous-private slices from a pager VMA snapshot, releases the
  VMA guard, then acquires the process-state lock to discard PTEs. This gap
  already existed in the pre-optimization `current_spans()` path. A racing
  fixed replacement needs a regression and a generation-bound snapshot/effect
  transaction across both direct and broker edits; the single-thread memory
  suite does not exercise it.

## Non-IPC Ring-0 Syscall & Wait/Pipe/MM Optimizations (2026-12-04)

- **MM & madvise:** Added `RetainedCurrentUserProcessState::{with_process_state_mut, try_with_process_state_mut, live_identity_generations, visit_pager_vma_regions_in_range}` (`kernel/ps/src/multitask/mod.rs`), zero-alloc `pager_vma::visit_regions_in_range` (`pager_vma.rs`), and `HandleTable::clear_covered_surface_mappings` (`user/handles/table.rs`). Collapsed lock acquisitions and stack-allocated spans/pieces (`InlineList`) in `madvise_discard_range` (`mm_query_ops.rs`) and `MmOpGuard` (`mm_direct_ops.rs`), used zero-alloc surface clearing in `broker_unmap` (`mm_broker_ops.rs`), and added a single-PT fast walk for non-writable `protect_user_pages_at` (`kernel/mm/src/memory/address_space.rs`).
- **Pipe, AF_UNIX, futex/waitset, & local VFS seek:** Eliminated heap `Vec<PipePage>` staging, 4 KiB page zero-fills, and per-page charge/uncharge calls in `PipeShared`/`PipePage`/`Graveyard` (`kernel/ps/src/user/pipe.rs`) and 64 KiB bounce zero-fills in `pipe_read`/`pipe_write` (`local_fd.rs`). Added `UnixSocketHandle::try_send_owned` + `try_recv_into` / `spare_buf` reuse (`unix_socket.rs`, `local_unix.rs`), `FUTEX_TOTAL_WAITERS` / `FUTEX_TASK_BUCKET_COUNTS` & `TASK_WAITER_COUNTS` empty-table lock skips (`futex_thread.rs`, `waitset_broker_ops.rs`), lazy `rtc::ticks()` in `acquire_vfs_cursor_gate` (`ipc_helpers.rs`), and dropped redundant `RemoteVfsRefGuard` on pure in-memory `RemoteVfs` `SEEK_SET`/`SEEK_CUR` (`vfs_meta.rs`).
- **Measured 1-vCPU KVM improvements (pre-opt -> post-final-edit, same `~921-931 ns` `vmexit_cpuid` anchor, vs Linux KVM p50):**
  `abi_madvise` `2,113 -> 791 ns` (Linux `771 ns`), `mmap_reserve_only` `1,132 -> 881 ns` (Linux `861 ns`), `munmap_resident_page` `1,412 -> 1,332 ns` (Linux `1,322 ns`), `mprotect_readonly` `1,452 -> 1,242 ns` (Linux `661 ns`), `seek_set_zero` `400 -> 330 ns` (Linux `270 ns`), `abi_lseek` `400 -> 350 ns` (Linux `250 ns`), `pipe_latency_1b` `7,253 -> 7,063 ns` (Linux `3,506 ns`), `socket_latency_1b` `7,063 -> 6,712 ns` (Linux `3,696 ns`), `pipe_transfer_64k` `41,448 -> 39,954 ns` (Linux `21,360 ns`), `socket_buffered_read_4k` `450 -> 420 ns` (Linux `641 ns`); 8-vCPU `wake_to_run_futex` `21,179 -> 15,859 ns`.
- **Verification on final code:** `cargo xtask check`, `cargo xtask formal-contracts check`, `bash formal/run-source-conformance.sh --static-only` (`1589` checks, `161` models), host unit tests (`kernel-compat` 617, `kernel-io-manager` 90, `kernel-mm` 216, `kernel-ps` 1309, `syscalld` 73, `vfsd` 286, `procd` 30, `rootd` 203), signed KVM smoke (`--chrome-compat-probe`, `--local-fd-probe`, `--storage-dvm-only`, `--gui-dvm-surfaces --rustos-vcpus 2`), and isolated `ipcbench` suites (`core_data`, `core_memory`, `core_abi`, `core_socket_buffered`, `core_seek`, `core_scheduler` 1&8 vCPU, `core_lifecycle`, `core_chrome`, `core_syscalls`) all passed.
- **Remaining non-IPC gaps & unverified gates:** `wake_to_run_futex` (`4,578 ns` vs Linux `2,685 ns`), `pipe_latency_1b`/`socket_latency_1b`, `pipe_transfer_1m` (`672 us` vs `332 us`), `socket_transfer_1m` (`582 us` vs `299 us`), and `thread_clone_exit_join` (`51.6 us` vs `15.6 us`) remain constrained by generic `dispatcher::dispatch` / `ReturnArchitecture` formal source contracts (vs `ipc_lane`'s `~881 ns` handoff) and `try_send`/page-allocation boundaries. `formal/verify-all.sh --profile pr` was not run (tree remains unsealed for PR gate).

## Ring-0 Compat VFS Overlay & Syscall Latency Optimization (2026-12-04)

- **Architecture split preserved:** Moved non-hardware filesystem state into
  `kernel/compat` (`KernelVfs` mounts for `/`, `TmpFs` `/tmp`/`/dev/shm`/`/run`,
  `EarlySystemCatalog` from `kernel/io-manager`, synthetic `/proc`, `/sys`,
  `/dev/{null,zero,full,random,urandom}`, per-process `cwd`, open descriptions,
  and POSIX/OFD/flock advisory locks), direct POSIX signal/credential/`rlimit`/
  `umask`/affinity/`memfd_create` state into `kernel/ps` + `kernel/compat`, and
  direct VMA tracking/`mmap`/`mprotect`/`munmap`/`brk`/`mremap`/`madvise`/`mincore`
  into `mm_direct_ops.rs`. Kept FAT32 `/data`/`/apps`/`/system/registry`,
  hardware `/dev/dri*`/`/dev/input*`, `inotify` in `vfsd`/DVM, `rootd`
  Jobs/supervision, `loaderd`, `netd`, and `uiserver` in Ring 3.
- **Correctness & chromeprobe fixes:** Fixed `irq_safe` interrupt exclusion
  around `ROLE_SHARED_*_LOCKED` frame-ledger transitions (`kernel/mm/src/memory/phys.rs`,
  `frame_descriptor_ledger/api.rs`, `pager_fault_mapping.rs`), released
  `SNAPSHOT_JOB_ADMISSION` before `notify_endpoint` in `services/vfsd/src/snapshot_worker.rs`,
  checked `i64` offset overflow and preserved full `open_flags` in `kernel_vfs/mod.rs`,
  handled `O_CREAT|O_EXCL` on existing `TmpFs` nodes, stopped rewriting `/proc/<pid>/fd/<n>`
  magic links as textual symlinks in `lookup_symlink_target`, and enforced
  `F_SEAL_WRITE`/`F_SEAL_FUTURE_WRITE` on memfd `/proc/self/fd` reopen in
  `proc_identity::validate_memfd_reopen_with_seals`.
- **Scheduler & syscall optimizations:** Added `yield_work_pending` /
  `yield_fair_competitor_ready` (`kernel/ps`) so `sched_yield` skips scheduler
  entry when queued local tasks are budget-refused/excluded (`sched_yield`
  p50 `1,993 ns -> 140 ns` at 1 vCPU, `160 ns` at 8 vCPU), zero-alloc
  `getdents64_into` and `/` entry cache (`seek_directory_page` `310 ns`),
  lockless `ACTIVE_LOCK_NODES` fast skip (`file_open_close` `1,011 ns`), and
  stack `InlineRanges<8>` in `direct_mprotect`. `formal/verify-all.sh --profile pr`
  remains unsealed until the PR formal gate is run explicitly.

## Final-close breakdown (2026-12-04, validation running)

- Existing vfsd-side sampling (`build/bench-vfs-close-phases/profile-vfsd-only.log`)
  saw ~19.3 µs median close-handler time and ~15.2 µs median rootd round trip
  under `core_abi`; these are mixed close sites, not subtractions from the
  isolated 72 µs final-close p50. Added optional kernel-side sampling of the
  close exchange, post-commit visibility ACK, and deferred queue depth.
- The deferred mutation queue compacted its whole array tail when replay
  removed the physical head. That head now reuses the existing FIFO pop;
  the ordering of non-head selective removal and in-flight ownership is
  unchanged. Keep the `RUSTOS_VFS_LEGACY_DEFERRED_RING_SHIFT=1` control until
  the signed 1-vCPU ABAB says whether this lowers caller-visible latency.
  Check task `bg-32` and `build/bench-vfs-close-phases/`. No rootd policy,
  quota, or checkpoint/ack semantics have been moved or bypassed.

## Mutable EOF and positioned directory pages (2026-12-04)

- Provider-lifetime pinned tmpfs files can grant the existing kernel cursor
  mechanism. `SEEK_END` asks vfsd for the live inode length without writing a
  cursor checkpoint. This is still an IPC, not a shared size mirror.
- Positioned `getdents64` takes a kernel cookie and returns the next cookie;
  kernel holds the shared description gate and updates only after copyout.
  Replacement vfsd revalidates the restored description and uses the live
  kernel cookie. Volatile descriptions retain existing `ESTALE` handling.
  `lseek` and `getdents64` now send only the declared response payload.
- Native tests, TLC (518 distinct states), `cargo xtask check`, formal
  registry and static conformance passed. The first legacy run exposed
  null getdents buffers incorrectly yielding `EINVAL`; use the Linux
  pointer-error mapper (`A1-null-einval.log` preserves the failed run).
  The corrected signed 1-vCPU Chrome compatibility probe passed.
- [Matched ABAB](../../build/bench-vfs-cursor/results.md), raw p50/p99 µs:
  mutable EOF 25.137–28.203/43.351–74.239 → 4.699–4.819/6.823–12.864;
  one-record directory 57.938–61.064/83.667–200.956 → 5.881–6.111/9.508–15.409.
  Same-ELF Linux Cloud Hypervisor is 0.291/0.291 and 0.421/0.431 respectively;
  CPUID still differs by ~16%, so these are raw observations, not gate parity.
  Signed `core_abi` also completed: multi-record getdents 10.069/15.179 µs,
  executable open 59.672/129.022 µs, five expected unsupported scenarios.
- Remaining: actual provider restart injection, mutable size mirror, and SMP.
  For open/close, existing fused rootd IPC already charges/releases the
  exact Job and writes the recovery record in one turn. `abi_close` now
  measures the final reference separately from OPEN. Matched 1-vCPU
  ABI/Chrome reruns and the [375-number census](../../build/bench-vfs-close/coverage.md)
  completed: RustOS executable open 64.100/119.244 µs, close 72.266/135.434 µs;
  same-VMM Linux 0.771/0.781 and 0.441/0.451 µs. The Chrome close scenario
  independently measured 71.454/225.292 vs 0.391/0.411 µs. ABI core churn
  rotated the journal four times. Do not defer final close or make vfsd
  choose its own quota. A
  lower-latency replacement needs explicitly delegated bounded credits and
  restart-safe record publication, or a measured reduction inside that turn.

## Immutable boot-image EOF seek (2026-12-04)

- Fresh vfsd opens sourced from the authenticated early boot image can grant
  the exact immutable length. An ordinary read-only open or replayed receipt
  cannot acquire this proof. Compat can apply `SEEK_END` locally under the
  existing exact endpoint epoch, descriptor pin and live-cursor gate; no
  length IPC or checkpoint is issued on that path. Other descriptors keep the
  live provider lookup.
- `core_seek` now pins the initd fixture to the early-system image digest and
  places byte-identical bytes in the Linux baseline. [1-vCPU ABAB](../../build/bench-immutable-eof/results.md):
  immutable EOF p50 6.142–6.713→0.411–0.421 µs, p99 9.287–26.710→0.441–0.451 µs;
  same-ELF Cloud Hypervisor Linux 0.281/0.291 µs. Mutable tmpfs probes alternate
  growth via `pwrite` and shrink via `ftruncate` on an independent fd after
  unlink, validating EOF and the committed position every time. All runs
  passed; RustOS mutable EOF still takes ~29–31 µs p50. No mutable size mirror
  or concurrent-update/restart claim.
- Kernel/PS/vfsd/ipcbench/xtask native tests, Linux runner Python tests,
  `cargo xtask check`, static source conformance, and signed 1-vCPU Chrome
  compatibility smoke passed.

## File seek latency: epoch-bound local cursor and EOF query (2026-12-04)

- Funded vfsd `OPENAT` grants SET/CUR only for regular descriptions not
  requiring a live node lookup. Compat binds the grant to the pre-send
  endpoint epoch, checks it again after acquiring the existing cursor gate,
  and pins the exact fd. Local seeks update the shared live cursor only;
  settlement cannot renew the original grant. Ungranted/node-backed files,
  directories, and replacement providers keep the service path. `O_PATH`
  seeks reject with EBADF. Admitted SEEK_END still queries live length in
  vfsd but no longer commits a redundant provider cursor checkpoint.
- `core_seek` includes nonzero SET/CUR movement plus dup, read/pread,
  invalid/overflow offsets, O_PATH and EOF validation outside the interval.
  [Phase 1 ABAB](../../build/bench-vfs-seek/results.md): moving SET/CUR p50
  29.15–31.23 → 0.401 µs (same-ELF Linux Cloud Hypervisor 0.291–0.301 µs).
  [Final EOF cohort](../../build/bench-vfs-seek/eof/results.md): 30.928/68.900
  → 6.041–6.642/10.019–10.109 µs p50/p99; same-ELF Linux 0.291/0.291 µs.
  Final moving SET/CUR p50 0.401–0.411 µs. The gain is raw, not anchor-normalized.
- `cargo xtask check`, native kernel-compat/ps/vfsd/ipcbench/xtask tests,
  formal contract registry, TLC seek grant model (431 distinct states), a
  mutation that illegally checkpoints a local seek rejected by TLC, and
  signed 1-vCPU Chrome compatibility smoke passed. Live provider replacement
  while seeking and loaded-host/SMP latency were not exercised. Open/close
  and directory getdents remain on their separate recovery/control paths.

## Expanded syscall census and sustained VFS checkpoint churn (2026-12-04)

- Added 44 raw `core_abi` scenarios for private tmpfs files, AF_UNIX,
  process-local queries and equivalent settings. The final reference report
  `build/bench-syscall-next/pressure/results.md` combines paired 1-vCPU
  archives (ELF/source bound per suite): 128 timed syscalls out of 375, 163
  unattempted, 4 tested ENOSYS, 6 attempted/compound-only (including memfd
  `fchmod` EOPNOTSUPP), 57 intentionally excluded, 17 legacy/reserved.
  No cross-OS ratio: same-VMM CPUID p50 still differs 15–16.2%.
- The original extended suite exhausted the append-only kernel checkpoint
  journal; merely rotating it still exposed excessive live close tombstones
  and intermittent ENOSPC under real churn. Journal ABI v2 atomically replaces
  the log only after an epoch-, ticket- and count-bound snapshot. Rootd
  snapshots exact revisions/tombstones, uses stable reusable slots, and keeps
  parent-before-child scan order without renumbering unrelated rows on
  compaction. Compact checkpoint RPCs no longer publish an identical
  supervision snapshot between every request in the bounded main loop.
  Deferred visibility ACK admission now has a soft high-water mark: new lanes
  switch to the pre-existing exact synchronous ACK path before the recovery
  ledger fills; same-lane order and failure retry capacity are retained.
- Two shipping 1-vCPU runs and one 8-vCPU RustOS run each rotated four times
  at ~40,960 entries with no prior ENOSPC/fixture failures; all 109 supported
  `core_abi` scenarios completed in each run. Peak live rows at observed
  rotations dropped from 13,828 in the pre-watermark run to 514 in the final
  two 1-vCPU runs. 8-vCPU collection exited 0 with the documented unsealed
  warning; it was not compared with Linux. Real rootd restart during a staged
  rotation and the near-32K-live-row worst-case stall remain unverified.
- [Diagnostic profile](../../build/bench-syscall-next/control-profile-results.md):
  sampled rootd compaction reply p99 374.449 → 15.870 µs; multiple changes
  and differing live depths, not a single-toggle end-to-end speedup.
  Watch-only ABAB `openat` p50 was 49.132→49.493, 51.256→46.227 µs and p99
  163.275→160.121, 155.962→103.474 µs; no repeatable p50 gain. The hot
  path still pays multiple serialized IPC/checkpoint turns. Profile/remove
  redundant turns at the wire boundary next without weakening recovery;
  `getdents64`, `lseek`, `open` and `close` remain far from Linux.
- `cargo xtask check`, native tests (`kernel-compat` 614, rootd host-test 203,
  vfsd 286, ipcbench 25, xtask 437), formal registry check and source
  conformance (1,589 witnesses), signed Chrome compatibility KVM smoke
  (all cases, exit 0), and `git diff --check` passed. No formal PR seal,
  loaded-host or actual browser latency claim.

## Linux ABI census and VFS INFO optimization (2026-12-04)

- `core_abi` adds 70 named direct x86-64 Linux syscall scenarios. The sealed
  census requires exactly one full 2,000-sample distribution or typed failure
  per scenario. `tools/bench/syscall-coverage.py` includes every common/64
  entry of the Linux 6.12.94 catalogue, the archived Chrome entry counts, and
  the existing Chrome/VM/scheduler/process suites. Summary:
  `build/bench-syscall-coverage/results.md`: 375 entries, 85 individual paired
  timings, 4 RustOS ENOSYS scenarios (`alarm`, `openat2`, `pidfd_open`,
  `signalfd4`), 5 compound-only, 207 needing scenarios, 57 excluded and 17
  legacy/reserved. Same-source/host/ELF 1-vCPU Linux Cloud Hypervisor replays
  passed; CPUID still differed 13.8–16.2%, so no cross-OS ratio acceptance.
- RustOS `core_memory` COW and `core_lifecycle` fork returned EFAULT in the
  fresh baseline. The remaining rows are diagnostic, not whole-suite
  acceptance; investigate the raw archives before assuming a common cause.
- `vfsd` caches only immutable early-system `INFO` positive/definitive
  absent answers, leaving authorization, live metadata and checkpoints
  intact. `cargo xtask check` and `cargo test -p vfsd -p ipcbench -p xtask`
  passed (286 + 25 + 436 tests, 2 ignored before the added focused census
  validator test). Four 1-vCPU `core_chrome` boots passed in ABAB order:
  cache disabled/enabled `statx` p50 11.962→6.983 and 12.303→7.023 µs;
  `access` 11.802→6.723 and 12.133→6.803 µs. Kernel/app/source/host identity
  matched, vfsd binary hashes matched within each variant and differed across
  variants, CPUID p50 drift was <=1.1%. Cache-on `openat` in a separate
  `core_syscalls` boot was 47.338/114.023 µs p50/p99; no repeated openat
  improvement claim. `close` did not improve. Evidence:
  `build/bench-syscall-coverage/early-info-abab/results.md` and sibling logs.
- Still far from Linux for path queries and particularly open/close,
  directory enumeration and durable cursor updates. Profile the path walk,
  vfsd dispatch and rootd checkpoint/accounting stages separately before
  changing recovery semantics. No Linux-parity, actual Chrome, SMP or loaded
  host claim. Dispatch coverage and support are not the same as timed coverage.

## Chrome syscall hotpath measurements (2026-12-04)

- Added `core_chrome` to the same-ELF Linux/RustOS runner: the archived Chrome
  startup trace ranks futex, statx and epoll_wait highest by entry count. The new
  suite complements the existing memory, futex and buffered socket probes; it
  does not run Chrome. See [probe contract](../benchmarks/core-path-bundle.md).
- `cargo xtask check`, `git diff --check` and `cargo test -p ipcbench -p xtask`
  passed (25 + 436 tests, 2 ignored). On Ryzen 9 270 with 1 vCPU, all 11 new
  rows collected 2,000 samples on both OSes with identical archived ELF hashes.
  The paired harness refused ratios: CPUID p50 was 3,680 vs 3,240 ticks against
  the 3% limit. Replaying the same Linux 6.12.94 initramfs under the identical
  Cloud Hypervisor binary still gave 3,200 ticks (15% gap). Neither the gate
  nor sample selection was relaxed. Report and raw replay commands/logs:
  `build/bench-chrome-hotpaths/results.md` and sibling files.
- Diagnostic same-VMM p50/p99 in µs (RustOS vs Linux): `statx` path
  12.31/17.47 vs 0.61/0.62; executable `openat` 84.53/1385.06 vs 0.78/0.80;
  executable `close` 43.25/477.43 vs 0.40/3.60; real futex wake-to-run
  4.49/38.98 vs 2.69/11.80. Profile VFS path and handle teardown first; the
  live RustOS desktop/DVM and staged filesystem are not identical to minimal
  Linux. Neither actual Chrome latency nor SMP/loaded-host behavior was measured.
- Existing supplementary bundles did not complete on RustOS: `core_data`
  `small_files_open_close_128` ENOSPC; `core_lifecycle` `fork_exec_exit_wait`
  child status 2816 after sample 25. These are excluded from acceptance; retain
  the fresh raw evidence in `build/bench-chrome-hotpaths/` for investigation.

## Cloud Hypervisor default VMM switch + benchmarks (2026-12-04)

- **Default VMM switched from QEMU to patched Cloud Hypervisor v55.0:**
  - `tools/cloud-hypervisor/v55.0-rustos.patch` + `tools/rustos-ch-display.c` built cleanly via `tools/build-cloud-hypervisor.sh` into `build/artifacts/cloud-hypervisor/55.0/{cloud-hypervisor,CLOUDHV.fd,rustos-ch-display}`.
  - Added `virgl_renderer_get_fd_for_texture2` fallback in `virtio-devices/src/gpu.rs` when `virgl_renderer_resource_get_info_ext` returns `fd = -1`, `FIONBIO` ioctl allowance in `virtio_input` seccomp rules (`virtio-devices/src/seccomp_filters.rs`), and Desktop GL Core 150 + GLES2 100 shader + VAO support in `tools/rustos-ch-display.c`.
  - Switched `tools/xtask/src/config/mod.rs`, `tools/xtask/src/kvm.rs`, and `tools/xtask/src/kvm/*.rs` to launch Cloud Hypervisor, `passt --vhost-user` (`--dns-forward 10.0.2.3 --dns-host <routable_v4_or_8.8.8.8>`), and `rustos-ch-display`; fixed `dvm_input_doorbell` peer collision, ivshmem region sizes, and headless `required_dvm_gpu_ready` handling.
  - Added per-CPU KVM pvclock (`MSR_KVM_SYSTEM_TIME_NEW`) in `kernel/hal/src/arch/clock.rs` + `kernel/hal/src/api.rs` + `kernel/executive/src/boot.rs`, enabling `--rustos-vcpus 2`, `4`, and `16` on Cloud Hypervisor.
  - Updated `formal/run-source-conformance.sh` and `formal/implementation-mutations.tsv` for Cloud Hypervisor block/machine flags.
- **Verified in this batch:**
  - `cargo test -p xtask` (436 passed, 0 failed), `cargo test -p kernel-hal` (109 passed, 0 failed), `cargo test -p rustos-driver-domain-host` (51 passed, 0 failed), `cargo xtask formal-contracts check` (`models=161 flows=84 transitions=1033 witnesses=1589`), `formal/run-source-conformance.sh --static-only` (`checks=1589 models=161`), `cargo xtask check`, `cargo xtask build`.
  - `cargo xtask kvm-smoke` suites passed: base (`512 ms`), `--storage-dvm-only` (`568 ms`), `--gui-dvm-surfaces --screendump` (`939 ms`, `2880x1800`, `non_black=5184000`, `distinct_colors=256`), `--exercise-input` (`464 ms`), `--gui-dvm-surfaces --dvm-network-shmem --dvm-block-shmem --exercise-network` (`790 ms`), `--exercise-google-ping` (`934 ms`, `rtt_us=39621`), `--recovery-probe all` (`852 ms`), `--chrome-compat-probe` (`1444 ms`), `--rustos-vcpus 2` (`731 ms`), `--rustos-vcpus 4` (`620 ms`).
  - Interactive `cargo xtask kvm-run` (16 vCPUs): `interactive KVM DVM acceptance passed` with real pointer ingress (`109` events), `rustos-ch-display` DMA-BUF rendering (`2880x1800`), zero VMM stderr errors, and clean teardown.
  - Benchmarks: `cargo xtask bench`, `--isolate-probe ipc_rt_queued_0fd_16b`, `core_data` (`small_files_open_close_128` skipped on tmpfs `errno=28`), `tools/bench/run-disk-bench.sh`, and `core_socket_buffered`.
- **Not run / disconnected:**
  - `formal/verify-all.sh --profile pr` full formal seal/mutation run was not executed; `kvm-smoke` / `kvm-run` ran with unsealed profile warning.
  - `failure_snapshot.rs` still expects QEMU HMP monitor (`rustos-monitor.sock`) and falls back to `partial: connect failed guest monitor` on failure snapshots.

## Cloud Hypervisor headless bootstrap (2026-12-04)

- Cloud Hypervisor v55.0 + x86-64 `CLOUDHV.fd` reached GRUB and the signed
  nucleus, initially panicking without HPET or an architectural TSC-rate leaf.
  HAL now accepts an enumerated, rate-checked KVM `0x40000010` timing leaf,
  preserving invariant-TSC and single-vCPU/global-SMP admission. The signed
  RustOS image on one vCPU reaches `rootd` and `initd`.
- `cargo xtask cloud-hypervisor-smoke --vmm ... --firmware ...` runs both VMs
  headless, verifies ordered bootstrap frames and the DVM's authenticated
  control probe. Exact VMM PID/UID authenticates the private Unix endpoint;
  existing DVM agent image and HMAC contract are unchanged. The fw_cfg-enabled
  VMM build, firmware and logs are under `build/verify/cloud-hypervisor-v55.0/`;
  each smoke prints its separate `build/verify/cloud-hypervisor-smoke-*` path.
- `tools/build-cloud-hypervisor.sh` now builds pinned v55.0 with `fw_cfg` and
  `ivshmem` features and SHA-256-verified firmware under `build/artifacts/`;
  this prepares plain shared memory only, not MSI-X doorbell functionality.
- `cloud-hypervisor-smoke --block` now constructs a signed read-only block
  epoch and private disk snapshot, starts the fixed broker, pins RustOS as
  peer 0 before launching the DVM, and requires dual ready plus checksummed
  first-completion and storage-barrier milestones. Native tests cover signing,
  geometry, file privacy, no premature readiness and option-path injection;
  stock v55.0 refuses the required socket option and the smoke fails closed.
  An isolated Cloud Hypervisor broker-client prototype exchanged both directed
  eventfds with the actual RustOS broker (log `broker-real-interop.log`), but
  remains outside the shipped VMM. An isolated PCI prototype now wires BAR0,
  MSI-X table/PBA, broker worker, DeviceManager and CLI; it is not integrated
  into the pinned builder. Its first real two-VM block attempt failed before
  peer 0 connected because the CH vmm-thread seccomp policy blocked `getppid`
  (`rustos-vmm.log` in `build/verify/cloud-hypervisor-smoke-r8I3Sm/`). No
  guest IRQ or block I/O was verified. The actual Cloud Hypervisor doorbell
  product path is not complete. The existing
  block-transport and block-startup TLC models pass (15,032 and 3,457 states).
  The new Kani `read_only_block_rejects_mutations_and_bounds_admitted_reads`
  witness proves the existing shared request validator rejects write/discard/
  zero on a read-only epoch and bounds valid reads while permitting flush.
  `block_completion_binds_epoch_request_and_durability` proves exact epoch,
  request/slot and read/flush durability association (all four covers reached).
  Existing MSI-vector quarantine tests also pass under Loom and Shuttle, and
  21 kernel DVM-block native tests pass; none exercises the CH client or MSI-X.
  These model the old protocol and do
  not prove a new VMM device. Next implement the device and prove data-plane
  admission and read-only media barrier before
  touching GPU, USB or F5. CH's own v55 generic-vhost-user documentation says
  virtio-GPU does not work. The host's physical AMD GPU remains bound to the
  host; disconnecting it may destroy the running graphical session. CH v55's
  exposed fw_cfg `acpi_table` setting provisions CH-generated tables, and no
  equivalent of the current QEMU relocated VFCT injection has been verified.
  A safe, accelerated CH display backend and physical ownership/supervision remain
  separate unsolved requirements, not consequences of successful block I/O.
  No Cloud Hypervisor
  SMP, product supervision, dual-VM device recovery or physical GPU has been
  proved. The existing 1-vCPU QEMU storage-only gate passed on the new image.
- Audit found the TSC warp diagnostic floored nonzero sub-nanosecond counter
  differences to zero, allowing an observed backward step through SMP source
  admission. Conversion now preserves every nonzero observation. A separate
  unresolved design issue remains: 2-ms BSP/AP sampling cannot prove future
  cross-CPU monotonicity, drift, migration, or AP-to-AP ordering, and origin
  continuity math also requires audit; use HPET or a specified stable pvclock
  until a proper platform/time contract and tests are established. KVM's
  `MSR_KVM_SYSTEM_TIME_NEW` specification defines per-vCPU 32-byte versioned
  state; CPUID feature bit 24 plus time-info flag bit 0 explicitly advertises
  monotonic readings across CPUs. See
  https://www.kernel.org/doc/html/latest/virt/kvm/x86/msr.html; admission,
  seqlock memory ordering, page lifetime, CPU migration and clockevent semantics
  still need implementation and proof. The existing ClocksourceDeadline TLC
  model passes (71,373 states) but does not prove KVM pvclock or unbounded TSC
  synchronization. No new provisional SMP admission was added.

## Interactive KVM task-exit panic (2026-12-03 23:13 KST)

- Saved the original guest logs and failure/boot evidence under
  `build/verify/2026-12-03-2313-current-terminal/`. Boot readiness passed; the
  interactive session then failed at ~29.5 s. RustOS panicked at
  `kernel/ps/src/multitask/scheduler/current_terminal.rs:140` (`task exit lost
  original terminal producer`). The ASCII panic body interleaved with a
  concurrent IPC log. Linux DVM still reported completed GPU and present
  fences; neither GPU context loss nor a uiserver watchdog preceded the panic.
- The exiting task borrowed original Current, but `OriginalCurrent::stop`
  could neither observe an already-stopped task, acquire a retirement producer
  nor acknowledge a matching producer in `WaitingExecutor`. The capture has
  no exact exiting PID/TID or retirement row phase; Chrome was open, not shown
  to be the task that triggered the panic. Source confirmed one path to the
  panic: a peer holds `Reserved`/`Claimed` while local exit finds neither a
  stopped task nor `WaitingExecutor`.
- Exact Current now joins under Terminal50 without taking effect authority;
  untouched peer rollback keeps a claimable `Parked` row with the first reason.
  Late completed stops are rechecked against original Current. The assertion
  still fails closed for a genuine missing producer and now reports slot/UID/CPU.
  The real row regression, 1,304 kernel-ps tests, four Loom + four Shuttle
  cases and SchedulerTerminalProducer TLC (103 distinct states) pass. Dropping
  the durable join bit kills the rollback test on both engines. This does not
  establish which branch the original run took. Signed check, static source
  conformance and a 16-vCPU KVM Chrome/input probe with a 35-second hold all
  passed. The KVM run did not force the racing exit or repeat the original
  interactive actions; the full PR seal was not run. Evidence is in
  `build/verify/2026-12-03-2313-current-terminal/validation/`.

## Host GTK scaling makes the desktop look jagged (2026-12-03)

- On this 2880×1800, 200%-scale KWin host, the same Chrome frame occupied
  a 2644×1652 fitted scanout in the maximized window, versus 2880×1800
  fullscreen. A 1200×92 Chrome toolbar crop matched nearest-neighbor
  resampling of the fullscreen capture exactly (`AE=0`, `RMSE=0`). QEMU
  11.1.2's Wayland GtkGLArea scanout uses `GL_NEAREST`; the guest buffer and
  Chrome flags were unchanged. Evidence: `build/verify/ui-presentation/`.
- The 1:1 comparison used KWin fullscreen on an already running QEMU
  window. Testing QEMU `full-screen=on` at startup instead passed the 2-vCPU
  interactive readiness/input checks but visibly stretched and clipped the
  desktop despite the same capture dimensions (`default-startup.png`). That
  change was reverted. F5 still fits the window; `--actual-size` remains an
  opt-in way around window fit. No general host presentation fix or original
  YouTube replay yet. Capture dimensions and liveness alone do not establish
  correct geometry.

## UI corner coverage and Wayland resampling (2026-12-03)

- The dock/rails, launcher tiles, caption group and server-rendered window
  chrome now share coverage for fill and a one-device-pixel stroke. The GPU
  atlas applies the same mask once after painting the window's color.
- Actual Wayland resampling uses two taps per axis on premultiplied channels;
  identity and exact crops preserve client pixels. Integer upscales patch the
  output region and its filter halo from the retained original. Pixel tests
  cover fragments, the curved stroke, transparent edges, crop isolation, all
  buffer transforms and partial-vs-full identity. Chrome's launch flags and
  the DVM's GPU sampler are unchanged.
- Signed workspace check and all 389 uiserver tests passed. The 2-vCPU KVM
  Chrome web probe plus keyboard/pointer ingress passed. Chrome reported
  1648x1164 → 1648x1164 and 1712x1248 → 1712x1248 (`native=1`), while
  WayClick reported 800x520 → 1600x1040 (`native=0`). This isolates the guest
  resample decision, not the host/GPU output. The later host scaling probe
  above covers the presentation boundary, not parity on the original YouTube
  workload. Logs: `build/ui-edges/`.

## UI/input wait publication and backpressure (2026-12-03)

- Inputd queue-level publication is post-unlock; compat maintains distinct
  native/evdev levels in the endpoint registry and maps local generations to
  monotonic broker revisions. Poll scans no longer ask STATS. Stale epoll
  reports cannot claim a MOD-rebound interest. Blocking input reads rewait only
  on an exact empty reply; short evdev reads retain the packet suffix.
- Uiserver uses an exact Wayland dispatch permit; the vendored epoll backend
  re-arms blocked output only for writable sockets. Snapshot expiry takes part
  in the UI sleep deadline; completion rejects overdue work under the same lock
  and worker admission scales to runnable distinct clients. Native evdev input
  uses only the signalled descriptor and never consumes past its output budget.
- The initial 8-vCPU / 50%-host-pressure proof exposed a separate callback
  flood (WayClick ~1,570–4,346 callbacks/s); `Idle` and `Backpressured` minted a
  frame permit on every turn. Those turns now use the existing independent
  15 ms pulse, even under backpressure (~65–93 callbacks/s on the second
  loaded run). `WaylandFramePacing` TLC passed (1,672 distinct states). The
  second loaded run still failed input acceptance; its active windows saw a
  65 ms startup gap and cursor lag at some sampling boundaries. Both that
  run and the following idle proof lacked a complete old heartbeat because
  the 256-byte debug envelope split off required fields. The v2 heartbeat
  fits one record, carries a sequence and never splices with verbose profiles.
  The final 8-vCPU / 50%-pressure run passed the unchanged three-window 55-FPS
  gate. UI samples 4–6 ran at 66/66/65 FPS with max input gaps 26/44/28 ms,
  exact cursor positions and no input drop/slow/error. The first window still
  saw a 68 ms gap. The prior idle `core_gui` capture had UI-drain→DVM completion
  p99 17.406 ms and max 20.219 ms, not a pressure or scanout claim.
- Focused Loom/Shuttle (`formal/ring-proofs.d/ui.tsv`) cover the UI epoch/token,
  acknowledgement, broker restart revisions and late queue publications.
  The real service-crash/rebind scenario is not injected by the ordinary KVM
  input smoke. Its result cannot qualify physical GPU latency or prove an upper
  bound on retry/readiness scheduling. A stalled underlying snapshot read still
  owns its worker until it returns; cancellation is not a provider interrupt.
- Remaining lifecycle audit: DVM policy-consumer withdrawal is called after
  releasing the endpoint registry; review exact transport incarnation custody
  if service restart can overlap that cleanup (rather than merely wait-set
  rebind). Ordered netd session ACK/backoff is still an intentional barrier and
  should be measured separately from normal input. See `build/ui-wake-checks/`.

## `wb17`: storage IRQ wake latency and DVM WC copy (2026-12-03)

- No alternating A/B boots. Joined three-boot phase counters by FLUSH request
  ID and matched 2 MiB / 467 random write requests through FAT, storaged and
  the DVM. FAT packing/retirement was 0.42–0.46 ms and `pwrite` 0.94–1.16 ms;
  after bounding the relay work, 107/107 measured parks saw an IRQ, with
  13.13–20.77 ms per flush from last IRQ to resume.
- `kernel-hal` / `kernel-ps` / DVM block IRQ now bring the existing local
  clockevent forward only for an already pending local scheduler request
  after waking a waiter. No scheduling policy, raw-lock gate, normal quantum,
  or remote notification change. Instrumented IRQ-to-resume fell to
  0.61–1.96 ms and app random fsync to 12.98–17.11 ms. The clockevent model
  covers an earlier device-wake edge without resetting the quantum.
- Linux DVM block relay uses fenced SSE4.1 WC streaming loads when aligned and
  supported, falling back to exact `memcpy`. Sequential DVM copy reduced
  from 13.68–14.90 ms to 0.85–1.26 ms. A bounded producer recheck eliminates
  stale snapshot ACKs (random ACKs 41–65 to 33–34) while keeping the final
  ACK, watchdog deadlines, publication ownership, and media barrier.
- Raw evidence and matching checks: `build/read-path/wb17-probe/` and
  [measurement contract](performance/file-read-path.md#wb17-writeback-wait-attribution-and-fixes).
  Temporary kernel, service, app and DVM probes are removed from production.
- Clean `wb17` three-boot medians: sequential write+sync 138.11 MiB/s
  (`wb16` 66.03, recorded Linux 78.92); random write+sync 26,627 IOPS
  (`wb16` 14,536, `wb11` 28,220, Linux 51,157). First/repeat read and random
  read p99 regress vs `wb16`. Cached-read tails and small-file copy still
  need their own attribution, not conjecture from aggregate timing.
- Passed native relay selftest and signed DVM verification, host tests for
  `kernel-hal`, `kernel-ps`, `kernel-io-manager` and `kernel-compat`, signed
  `cargo xtask check`/`build`, three verified uninstrumented boots,
  two-vCPU storage smoke, GUI recovery-all and Chrome smoke. TLC for
  `PerCpuClockeventLifecycle` passed (3271 generated, 1636 distinct, depth
  35); regenerated the contract witness index and passed static conformance
  (1588 checks), docs, and diff checks. See `build/read-path/wb17-checks/`.
  Full PR/nightly seal and loaded-host latency were not qualified.

## `diskbench` short control replies, indexed checkpoints and dirty windows (2026-12-03)

- Kept the `wb10`–`wb11` user-copy extable, FAT32 contiguous allocation,
  proof-publication, pin-batch and cache fixes. The Antigravity session
  `724ec4ba-d45f-4a83-b863-1e9e929974fa` confirms `wb11` used the same
  `build/disk-bench-suite/seed/disk.img` as these runs. No `Cargo.toml` changes.
- `wb12`: exact short checkpoint frames between `vfsd` and `rootd` (legacy
  commercial frames still supported); copy large-write suffixes into
  uninitialized spare capacity and publish only a fully copied suffix.
  Corrected the output probe once and then removed all temporary probes/log
  dirs. See [performance notes](performance/file-read-path.md) for the timing.
- `wb13`: replaced per-sector tree entries with 4 KiB dirty windows and exact
  sector validity in `storage-fat`; send a 64-byte storaged write ACK;
  preserve confirmed write prefix and quarantine unknown outcomes. Rootd
  tracks only affected checkpoint descendants, vfsd no longer mirrors
  durable revision/operation in separate trees, and clean hits check the live
  DVM epoch without constructing a geometry reply.
- `wb14`: kernel↔vfsd exact control replies, lazy diagnostic formatting and
  a preallocated operation index for the kernel checkpoint journal. `wb15`
  additionally removes the global registry lock and allocation from nonfinal
  remote-VFS guard drops; final close remains serialized. The Loom and
  Shuttle test checks the unique final release and publication by prior
  holders. No journal batching: the existing per-record commit point and
  partial-prefix replay behavior are unchanged.
- `wb16`: compat parses a common reply header and reuses the received IPC
  allocation instead of expanding a short control reply into a zero-filled
  fixed wire struct. It rejects lengths before exposing payload bytes. The
  remote-VFS counter uses checked RMWs on locked paths and retains the
  nonfinal CAS/locked-final split.
- Evidence directories: `build/read-path/wb15-checks/` and
  `build/read-path/wb16-checks/`. The workload and seed were unchanged;
  `linux-wb15-{1,2,3}` is a new Linux control interleaved with `wb15`.
  `wb15` reached 78.83 MiB/s sequential write+sync vs that control at
  78.92 MiB/s. `wb14` reached 71.19 MiB/s vs the older Linux 71.28 MiB/s.
  Final `wb16` medians vs this Linux control: repeat read 9874.42/10503.82
  MiB/s; seq write+sync 66.03/78.92 MiB/s; random read 360942/1071641 IOPS;
  random write 561112/589473 IOPS; random write+sync 14536/51157 IOPS;
  small-file copy 987/10414 files/s. All three `wb16` boots verified data
  and mmap coherence, but the requested performance target is not met.
  Random read and random write+sync regressed against `wb11`; do not treat
  the one `wb15` sequential parity cohort as a repeatable parity claim.
- On `wb15`, passed the signed check/build, requested host crate tests
  (fatfs 31, rootd 200), both refcount proofs, 3 RustOS and 3 Linux boots,
  all three requested smoke scenarios, docs, contract registry, static
  source conformance, and whitespace checks. `wb16` re-passed the changed
  compat crate tests (611), Loom/Shuttle, signed check/build, three KVM
  benchmark boots, storage-only, GUI/all-recovery and Chrome smoke, docs,
  contract registry, static source conformance (1587 checks), and diff check.
  The pre-existing modified recovery model also passed TLC (`generated=547
  distinct=214 depth=15`). Full PR/nightly formal seals were not run.

## Ring 0 dirty cache, pipelined storaged writes, O(1) FAT dir index, and combined rootd open/close (2026-12-03)

- **Ring 0 clean+dirty unified page cache & `dvm_generation` proof fix (`wb6`):**
  - Fixed `vfsd` passing `MapRegistry` `id.generation` instead of `dvm_generation` in `RustosVfsCleanCacheArgs` (`libs/rustos-user-abi`, `kernel/compat`, `services/vfsd`), which caused `verify_live_clean_cache` `ESTALE` on non-first files.
  - Added `SlotState::Dirty` (`MAX_DIRTY_PAGES = 2048` = 8 MiB, `try_write_range`, `OP_DRAIN_DIRTY`/`OP_ACK_DIRTY`, epoch migration across `vfsd` restarts) in `kernel/compat/src/vfs_clean_cache.rs` + `vfs_socket.rs`, wired `drain_dirty` / `write_mapped_at_drained` in `services/vfsd/src/state_storage.rs` & `libs/storage-fat/src/read_map.rs`, raised `storage_write_batch::MAX_RUNS` to 32, and hoisted `update_windows` per write in `libs/storage-fat/src/lib.rs`.
- **Pipelined DVM block writes in `storaged` (`wb7`):**
  - Added `write_group_pipelined` in `services/storaged/src/block.rs` & `write_ordered_group_pipelined` in `services/storaged/src/main.rs` (submitting up to 32 disjoint batch runs concurrently with `DVM_WAIT_TICKET_SET`, handling `EAGAIN` ring backpressure, and quarantining uncertain failures).
- **FAT directory indexing & `rootd` combined open/close IPCs (`wb8`–`wb9`):**
  - Added `dir_cluster_key`, `entry_at`, `scan_slots`, `generate_short_name_with`, and `write_new_file_at` in `vendor/rust-fatfs/src/{dir.rs,dir_entry.rs}`, and cached `dir_index` (`CachedDirIndex`) across `libs/storage-fat/src/{lib.rs,fs_volume.rs,read_map.rs}` so lookup and create are O(1).
  - Added `COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH` (`33`) and `COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE` (`34`) across `libs/rustos-user-abi`, `services/rootd`, and `services/vfsd` (`open_billing.rs`, `checkpoint_batch.rs`, `provider_accounting.rs`, `state_checkpoint.rs`, `state_storage.rs`, `state_files.rs`), cutting steady-state open/close `rootd` IPCs in half while preserving `VfsOpenDescriptionRecovery` and `ProviderBilling` semantics.
  - Added `DATA_FAT_MOUNTED` fast path in `services/vfsd/src/state_storage.rs` to skip redundant `tmpfs_owns`, `early_system` syscalls, and symlink walks on clean `/data/...` paths, and widened `read_maps` capacity from 512 to 4,096.
- **Three-boot medians (`wb4` → `wb9` / `linux`, same 16 MiB signed seed in `build/read-path/`):**
  - `First read`: `284.32 → 465.22 / 476.45 MiB/s` (`97.6%` Linux parity)
  - `Repeat read`: `7866.36 → 8053.88 / 9652.24 MiB/s` (`wb6` median `9638.70 MiB/s`)
  - `Seq write+fsync`: `53.06 → 55.71 / 71.28 MiB/s`
  - `Rand read`: `533043.49 → 469268.85 / 921629.12 IOPS`, p99 `2.44 → 2.48 / 1.63 us`
  - `Rand write`: `34718.70 → 477278.47 / 515976.63 IOPS`, p99 `96.08 → 3.31 / 2.99 us` (`+1,275%` vs `wb4`)
  - `Rand write+fsync`: `9896.23 → 14480.62 / 48395.36 IOPS` (`wb6` `5618.00 → wb9` `14480.62`)
  - `Small-file copy`: `1.43 → 1.28 s` (`718.57 → 798.95` files/s; `wb8` `1.19 s`, vs Linux `0.10 s`)
- **Verified on this build:** `cargo xtask check`, host unit tests (`kernel-compat` 610, `rustos-user-abi` 158, `vfsd` 284, `storaged` 54, `rootd --features host-test` 200, `storage-core`, `storage-fat` 56+1 doctest, `xtask`), signed `cargo xtask build`, 3x KVM `diskbench` (`wb9-{1,2,3}`, all `diskbench: verified`), `--storage-dvm-only --timeout 120`, `--gui-dvm-surfaces --recovery-probe all --timeout 180`, `--chrome-compat-probe --timeout 180`, `check-doc-layout.py`, `cargo xtask formal-contracts check`, `formal/run-source-conformance.sh --static-only`, TLC `VfsOpenDescriptionRecovery` (`generated=547 distinct=214 depth=15`), and `git diff --check`. Remaining architectural floor / unrun: `Small-file copy` and `Rand write+fsync` remain bounded by microkernel IPC hops (`kernel <-> vfsd <-> rootd`) and single-threaded synchronous `pwrite` in `rustos-dvm-block.c`; full `formal/verify-all.sh --profile pr` / `--profile nightly` not run.

## Ring 0 clean-cache prewarm/readahead and cursor-synced write optimization (2026-12-03)

- **First read optimization (`VFS_CLEAN_CACHE_OP_PREWARM` + 512 KiB readahead):**
  - Added `VFS_CLEAN_CACHE_OP_PREWARM` (`5`) in `libs/rustos-user-abi/src/syscall.rs`,
    `ensure_pool_frames` / `prewarm` in `kernel/compat/src/vfs_clean_cache.rs`, and
    `broker_prewarm` in `kernel/compat/src/user/syscall/linux/clean_cache_ops.rs`
    (called from `services/vfsd/src/state_storage.rs::ensure_mounted` when writable
    `/data` mounts), and removed the redundant pre-copy `verify_live_clean_cache` check
    in `broker_supply` (retaining post-publish proof validation + retire).
  - Added `512 KiB` (`VFS_CLEAN_CACHE_MAX_SUPPLY_BYTES`) sequential readahead on
    page-aligned `>= 32 KiB` mapped misses in
    `services/vfsd/src/state_storage.rs::read_mapped_with_readahead` (reusing
    `VfsStorage::readahead_buf` in `storage_owner.rs`), plus intra-loop
    `vfs_clean_cache::try_read_range` hits on subsequent chunks in
    `kernel/compat/src/user/syscall/linux/service_ops/vfs_socket.rs::read_remote_vfs_file_loop_inner`
    (`First read` 16 MiB reduced from 384 `PREAD64`+supply round trips to 32).
- **Sequential write / small-copy IPC optimization (`VFS_WRITE_FLAG_CURSOR_SYNC`):**
  - Skipped per-chunk synchronous `rootd` `checkpoint_handle_state` IPCs for non-`O_APPEND`,
    non-empty regular-file writes with `VFS_WRITE_FLAG_CURSOR_SYNC` in
    `services/vfsd/src/state_files.rs::vfs_write` while keeping in-memory
    `checkpoint_operations` replay and Ring 0 `RemoteVfsOpenDescription` live cursors;
    retained durable `rootd` checkpoints for `O_APPEND`, zero-byte, and legacy writes.
  - Updated `services/vfsd/src/cursor_sync.rs` unit tests,
    `docs/ai/abi/vfs-storage.md`, `docs/ai/performance/file-read-path.md`,
    `formal/CONFORMANCE.md`, and `formal/vfs-open-description-recovery/VfsOpenDescriptionRecovery.tla`.
- **Three-boot medians (`wb2` → `wb4` / `linux`, same 16 MiB signed seed in `build/read-path/`):**
  - `First read`: `235.98 → 284.32 / 476.45 MiB/s`
  - `Repeat read`: `8650.99 → 7866.36 / 9652.24 MiB/s`
  - `Seq write+fsync`: `45.12 → 53.06 / 71.28 MiB/s`
  - `Rand read`: `415889.24 → 533043.49 / 921629.12 IOPS`, p99 `2.50 → 2.44 / 1.63 us`
  - `Rand write`: `50213.01 → 34718.70 / 515976.63 IOPS`, p99 `46.53 → 96.08 / 2.99 us`
  - `Rand write+fsync`: `12275.33 → 9896.23 / 48395.36 IOPS`
  - `Small-file copy`: `1.50 → 1.43 / 0.10 s` (`680.65 → 718.57` vs `10269.55` files/s)
- **Verified on this build:** `cargo xtask check`, host unit tests
  (`kernel-compat` 609, `rustos-user-abi` 158, `vfsd` 284, `storage-core` 15,
  `storage-fat` 55+1 doctest, `xtask` 431 passed / 2 ignored), signed
  `cargo xtask build`, 3x KVM `diskbench` (`wb4-{1,2,3}`, all `diskbench: verified`),
  `--storage-dvm-only --timeout 120`, `--gui-dvm-surfaces --recovery-probe all --timeout 180`,
  `--chrome-compat-probe --timeout 180`, `check-doc-layout.py`,
  `cargo xtask formal-contracts check`, `formal/run-source-conformance.sh --static-only`,
  TLC `VfsOpenDescriptionRecovery` (`generated=547 distinct=214 depth=15`), and
  `git diff --check`. Not run: full `formal/verify-all.sh --profile pr` / `--profile nightly`.

## Buffered writeback, in-place mapped writes, and directory cluster cache (2026-12-03)

- Moved `FatDisk` dirty blocks (`DirtyBlock::S512` inline 512 B values, 8 MiB
  capacity, `63 KiB` coalesced `write_batch` drain) and 32x 60 KiB read
  windows into `SharedDevice` (`libs/storage-fat/src/lib.rs`), deferred implicit
  `FatDisk::flush()` drains when `writeback_no_barrier` is enabled (flushing on
  8 MiB watermark, `FatVolume::flush` / `fsync`, or `unmount`), overlaid dirty
  blocks seamlessly in `SharedDeviceOverlay` (`read_map.rs`) without flushing
  inside `plan_read`, and cached `FatGeometry`.
- Added metadata-only `write_maps` (`FAT + dir entry` deps) and O(1) in-place
  `FatVolume::write_mapped_at` + `plan_write_map` (`read_map.rs`), bypassing
  directory walks and O(file_size) FAT cluster walks on in-place overwrites
  while revoking overlapping read maps / Ring 0 clean cache entries cleanly.
- Added `FileSystem::dir_from_cluster` + `DirEntry::dir_cluster` in
  `vendor/rust-fatfs` with a 256-entry `dir_cache` in `FatVolume` (cleared on
  `rmdir`/`rename`), removed the duplicate post-create scan in
  `FatVolume::open_prepare`, added `write_maps` + `invalidate_write_data_caches`
  in `services/vfsd/src/state_storage.rs`, and widened `ReadResolveEntry` cache
  to 16 slots shared across `open_on_mount`, `note_open_node_and_bind`,
  `write_at_path`, `note_close_node`, and `read_mounted_path_into`.
- Three-boot medians (`ring0-cache` → `wb2` / `linux`, same 16 MiB signed seed
  in `build/read-path/`):
  - `Repeat read`: `7622.35 → 8650.99 / 9652.24 MiB/s`
  - `Rand read`: `485036.80 → 415889.24 / 921629.12 IOPS`, p99 `3.47 → 2.50 / 1.63 us`
  - `Rand write`: `1798.65 → 50213.01 / 515976.63 IOPS` (p99 `1058.81 → 46.53 / 2.99 us`)
  - `Rand write+fsync`: `1711.90 → 12275.33 / 48395.36 IOPS`
  - `Seq write+fsync`: `33.75 → 45.12 / 71.28 MiB/s`
  - `Small-file copy`: `2.70 → 1.50 / 0.10 s` (680.65 vs 379.18 files/s)
  - `First read`: `237.72 → 235.98 / 476.45 MiB/s`
- Verified on this build: `cargo xtask check`, host unit tests (`kernel-compat` 609,
  `rustos-user-abi` 158+1, `storage-core` 15, `storage-fat` 55+1, `vfsd` 284),
  signed `cargo xtask build`, 3x KVM diskbench (`wb2-{1,2,3}`, all
  `diskbench: verified`), `--storage-dvm-only --timeout 120`,
  `--gui-dvm-surfaces --recovery-probe all --timeout 180`, and
  `--chrome-compat-probe --timeout 180`, plus `git diff --check`,
  `check-doc-layout.py`, `cargo xtask formal-contracts check`, and
  `formal/run-source-conformance.sh --static-only`.

## Ring 0 clean file-page data plane and DVM writeback (2026-12-03)

- Enabled `DVM_BLOCK_FEATURE_WRITEBACK` on writable DVM block headers in
  `tools/xtask/src/kvm/layout/block_transport.rs` (avoiding per-write
  `fdatasync` in `rustos-dvm-block.c` while keeping explicit FUA/`fsync` barriers).
- Added a `VfsPolicy`-gated Ring 0 clean file-page cache data plane
  (`SYS_RUSTOS_VFS_CLEAN_CACHE_BROKER` = `0x5255_0070` in `libs/rustos-user-abi`,
  8,192-slot 32 MiB bounded pool in `kernel/compat/src/vfs_clean_cache.rs`,
  `clean_cache_ops.rs` custody handler, `read_proof::verify_live_clean_cache`,
  and read/close/private-map hooks in `vfs_socket.rs` and `mm_broker_ops.rs`)
  while keeping all policy, namespace lookup, permissions, FAT extent planning,
  writes, and invalidation in Ring 3 `vfsd` (`services/vfsd/src/clean_cache.rs`,
  `state_storage.rs`, `state_files.rs`, `bulk_read_worker.rs`, `mount_table.rs`).
- Updated `libs/storage-fat` (`map_registry.rs`, `read_map.rs`, `lib.rs`): raised
  `MAX_REGISTERED_MAPS` to `1024`, added revocation/eviction collection hooks
  (`revoke_into` / `admit_into`) firing on writes, renames, unlinks, truncates,
  and map evictions, added `read_mapped_at_tracked` returning proof serials, and
  disabled redundant Ring 3 `FilePages` buffering when Ring 0 clean cache is active.
- `vfsd` supplies pages on mapped DVM reads (`OP_SUPPLY`), eagerly binds
  `remote_id` when reopening cached maps (`OP_BIND`), retires identities on
  `MapRegistry` revocations/evictions, `SHARED_PATH_FILES` promotion, or remount
  (`OP_RETIRE`), and toggles `VFS_CLEAN_CACHE_FLAG_INOTIFY_ACTIVE` when watches
  exist (`OP_SET_FLAGS`).
- Three-boot medians (`batch2` → `ring0-cache` / `linux`, same 16 MiB signed seed
  in `build/read-path/`):
  - `Repeat read`: `1284.01 → 7622.35 / 9652.24 MiB/s` (+493.6%, 5.94x)
  - `Rand read`: `73141.39 → 485036.80 / 921629.12 IOPS`, p99 `116.96 → 3.47 / 1.63 us` (6.63x IOPS, 33.7x lower p99)
  - `Seq write+fsync`: `8.29 → 33.75 / 71.28 MiB/s` (4.07x)
  - `Rand write+fsync`: `938.74 → 1711.90 / 48395.36 IOPS`, p99 `1613.45 → 1058.81 / 2.99 us` (1.82x IOPS)
  - `Small-file copy`: `8.04 → 2.70 / 0.10 s` (379.18 vs 127.44 files/s, 2.98x faster)
  - `First read`: `300.35 → 237.72 / 476.45 MiB/s`
- Verified: `cargo xtask check`, host tests (`kernel-compat` 609, `rustos-user-abi` 158+1,
  `storage-core` 15, `storage-fat` 54, `vfsd` 284, `xtask` 431 passed / 2 ignored),
  signed `cargo xtask build` (including SIMD custody pass), 3x KVM diskbench
  boots (`ring0-cache-{1,2,3}`, all `diskbench: verified`),
  `cargo xtask kvm-smoke --no-build --storage-dvm-only --timeout 120`,
  `--gui-dvm-surfaces --recovery-probe all --timeout 180`, and
  `--chrome-compat-probe --timeout 180`.
- Not run: full `bash formal/verify-all.sh --profile pr` / `--profile nightly`
  and multi-vCPU SMP qualification boots.

## FAT32 file-page slab, single-lock reads, and inline chunking (2026-12-03)

- Reverted the earlier `fill` trial (`read_file_cache_blocks` bypassing
  `BlockPageCache`), which regressed both first and repeat reads
  (`226.90 / 399.45 MiB/s` in `build/read-path/fill-*`), and continued from the
  three-step read-path work (`compact` → `local` → `shipping`).
- Replaced per-page `Vec<u8>` allocations in `libs/storage-fat/src/file_pages.rs`
  with a 256 KiB-slabbed 32 MiB clean file-page pool pre-warmed on writable
  `/data` mount admission (`mount_table.rs`, `FatVolume::prewarm_file_pages`),
  moved scratch into `SharedDevice` so `FatVolume::read_mapped_at` takes a
  single device lock, merged `VfsState::read_remote_into` into one `VFS_STORAGE`
  hold with a 4-entry `ReadResolveEntry` path cache and `last_read_map_key`
  fast path, widened `VFS_PREAD_FLAG_SMALL_REPLY` up to
  `VFS_IPC_PAYLOAD_CAPACITY` while keeping inline `PREAD64` 4 KiB-aligned
  (`61,440 B`) up to `VFS_BULK_READ_MIN_BYTES` (256 KiB), and bumped
  `VFS_LARGE_WRITE_MAX_BYTES` from 32 KiB to 60 KiB (`61,440 B`).
- Three-boot medians (`shipping` → `batch1` → `batch2` / `linux`, same 16 MiB
  signed seed in `build/read-path/`): first read `274.65 → 283.88 → 300.35 /
  476.45 MiB/s`; repeat read `931.56 → 1327.38 → 1284.01 / 9652.24 MiB/s`;
  random read `49409.60 → 73127.90 → 73141.39 / 921629.12 IOPS` (p99
  `142.38 → 121.65 → 116.96 / 1.63 us`); seq write+fsync `7.61 → 8.17 → 8.29 /
  71.28 MiB/s`; random write+fsync `876.87 → 973.73 → 938.74 / 48395.36 IOPS`;
  small-file copy `8.83 → 7.66 → 8.04 / 0.10 s`. Evidence:
  `build/read-path/results.tsv` and `build/read-path/{batch1,batch2}-{1,2,3}/`.
- Root cause identified for the remaining write / small-copy gap (~8.3 MiB/s,
  ~8 s): `tools/xtask/src/kvm/layout/block_transport.rs` leaves
  `DVM_BLOCK_FEATURE_WRITEBACK` unset (`features=0x9`), so
  `rustos-dvm-block.c` calls `fdatasync(state->device.fd)` on every single
  `DVM_BLOCK_OP_WRITE` even though `FatVolume` sets `writeback_no_barrier = true`
  and `storaged` passes `fua = false` on ordered write groups. Left unchanged to
  preserve write-through durability semantics unless explicitly authorized.
- No full PR gate (`formal/verify-all.sh --profile pr`), SMP, or writable-DVM
  live replacement bench run yet.

## FAT32 write-through groups and clean block cache (2026-12-03)

- Reused the same signed 16 MiB disk suite and immutable fixture from
  `build/disk-bench-suite/seed/`. Three fresh unmodified control boots in
  `build/disk-bench-cache/control-*`; lazy-cache and grouped-write trial
  cohorts are `page-*` and `group-*`.
- Added a 32 MiB clean, writable-device-only block pool in vfsd. A hit needs
  exact sector coverage, the live storaged endpoint, and a guarded INFO
  which validates current non-quarantined geometry and proof sequence. An
  overlapping mutation removes validity before submission. Stale proofs
  clear the pool; fresh data always comes through storaged.
- FAT emits bounded ordered write-through groups rather than accumulating
  acknowledged dirty data in vfsd across API calls. Storaged validates the
  whole group before any write, stops at the first failure, and acknowledges
  only a complete prefix. A group with unknown reply outcome fences future
  writes/barriers on that mount; `fsync` remains a device barrier.
- Follow-up fault/recovery gap outside the grouped path: the pre-existing
  single-run FatDisk path can retain the dirty run when the transport reply
  is lost. `vendor/rust-fatfs/src/file.rs` calls `flush` again in `Drop`, and
  vfsd's ordinary (non-group) write RPC invalidates only its endpoint binding
  on an ambiguous reply. A KVM turn that kills the storaged owner between
  submission and reply is needed to exercise that end-to-end before applying
  the group-style fence to ordinary writes; it was not injected here.
- Final medians (`control` → `final` / interleaved direct `linux`, three
  accepted boots each): first read 384.62 → 354.43 / 564.72 MiB/s;
  repeat read 382.67 → 751.51 / 8454.41 MiB/s; random read 11227 → 26163 /
  974494 IOPS; random write+fsync 925 → 882 / 48685 IOPS; small-file copy
  8.02 → 7.66 / 0.099 s. The clean cache trades some first-pass speed for
  reuse; sequential write+fsync is essentially flat (7.68 → 7.44 MiB/s).
  All guest checks and process exits passed, as did workspace check, native
  storage/ABI suites, and source conformance. Evidence: `build/disk-bench-cache/summary.tsv`.
- The stock recovery scenario disallows `--writable-storage`, so guarded
  cache behavior on live writable DVM replacement remains bench-unverified
  (native proof, invalidation and malformed-group tests passed). No full PR
  gate, raw SSD bandwidth, cold-random, SMP or power-loss result.

## FAT32 disk suite: sequential, random, and small-file copies (2026-12-03)

- Expanded `apps/diskbench` to 16 MiB sequential (128 KiB calls), 512
  deterministic 4 KiB QD1 positional reads/writes, and buffered copy of 1,024
  files (512 B–4 KiB). A fresh FAT32 fixture is cloned for every boot; all
  bytes are checked outside timed windows. `tools/bench/summarize-disk-bench.py`
  reports medians plus random p99 and write rates with/without the final barrier.
- First candidate: one invalidation-bound FAT tail cursor and 1–32 KiB
  regular-file `WRITE`/`PWRITE64` turns. Three accepted boots vs baseline:
  sequential write+fsync 6.76 → 7.37 MiB/s, random write+fsync 79 → 880 IOPS,
  small copy 13.19 → 8.71 s. Direct Linux control: 276.58 MiB/s, 48,723 IOPS,
  0.111 s respectively. This 16 MiB suite is a new control, not an extension
  of the older 4 MiB rates. First/read repeat and random reads did not match
  Linux's page-cache rates. Evidence: `build/disk-bench-suite/write-summary.tsv`.
- Final candidate: retain exact RMW sectors in existing bounded FAT windows,
  share checked FAT read maps with detached bulk workers, and admit 128 KiB
  mapped reads without changing the mmap cutoff. Three signed `final-*` boots
  and three interleaved direct Linux `linux-final-*` boots verified every byte.
  Baseline → final / Linux medians: first read 277.43 → 352.25 / 619.85 MiB/s;
  repeat read 269.43 → 397.62 / 10671.79 MiB/s; seq write+fsync 6.76 → 7.57 /
  76.47 MiB/s; random read 11163 → 10588 / 1054676 IOPS; random write+fsync
  79 → 897 / 50931 IOPS; small copy 13.19 → 8.39 / 0.098 s. Random-read
  throughput did not improve. Linux sequential write+fsync was variable
  across control cohorts (76–277 MiB/s); the guest's final fsync ranged from
  about 8 to 185 ms. Do not interpret the comparison as a bare-media rate.
- Evidence: `build/disk-bench-suite/summary.tsv` and per-boot logs with the
  same RustOS probe ELF. Workspace check, relevant native suites, source
  conformance and cached open-description TLC evidence passed. No full PR
  gate, raw/direct I/O, cold random, SMP or power-loss test.

## Sequential FAT32 disk throughput (2026-12-03)

- Added the opt-in `apps/diskbench` guest and `tools/bench/run-disk-bench.sh`;
  both KVM workloads clone the same `/data` FAT32 fixture and verify all bytes.
- Baseline artifacts and samples: `build/disk-bench/{before,control}-{1,2,3}/`.
  A 16 MiB seed timed out at 90 s with 9,632,768 bytes written; the comparison
  uses a 4 MiB file with 128 KiB app calls. The last periodic read counter
  reached 544 MiB including boot and verification, with ~0.15 s in DVM
  `pread`: compat fragmented writes into 512-byte VFS mutations, each
  restarting the FAT walk and flushing small FAT updates.
- Bounded 4–32 KiB sequential regular-file write suffix keeps VFS admission,
  mutation/cursor checkpoint and `fsync` behavior. The first candidate wrote
  in ~0.63 s vs 36.04 s baseline, but its read-alignment change regressed
  first reads (21.16 ms vs 15.88 ms median) and was dropped. An exact-length
  `PREAD64` that skipped a copy also regressed first reads (17.37 ms median)
  and was dropped. Both trial results are retained in `after-final-*` and
  `compact-*` respectively.
- Final medians (MiB/s, three independent KVM boots each), in first-read /
  immediate-repeat / write-plus-`fsync` order: before `251.82 / 301.14 / 0.111`,
  write-only `247.64 / 273.19 / 6.50`, Linux 6.12.94 direct FAT32 control
  `555.10 / 7450.00 / 22.29`. Write wall time fell `36.045 s -> 0.615 s`
  (~59×); read throughput did not improve. The Linux repeat sample includes
  its warm page-cache path, not physical SSD bandwidth.
- Evidence: `build/disk-bench/{summary.txt,write-only-*,control-accepted-*}`.
  Each RustOS boot reached the authenticated KVM acceptance line and all
  guest byte checks passed. The retained first write-batching image also
  matched both complete files in independent FAT32 readback after QEMU exit
  (separate cluster chains; `persistence-readback.txt`). Workspace check,
  relevant native suites, source conformance and the open-description TLC
  model passed. No full PR formal gate, random I/O, or power-loss test.

## Network speed: DVM/netd/kernel stream + zero-copy packet optimization (Batch 1–9, 2026-12-03)

- **Measured 1 GB isolated medians (`batch9`, 3 reps per VM run)**:
  - `passt` 1 vCPU: `1.600 s` down (`5000.69 Mbps`, `cpu=0.162..0.182 s`) / `2.085 s` up (`3836.74 Mbps`, `cpu=0.187..0.193 s`) — vs pre-Batch-1 `4.550 s / 3.511 s` and 1-vCPU Linux guest `0.824 s / 1.561 s`.
  - `passt` 4 vCPU: `1.746 s` down (`4582.68 Mbps`) / `1.777 s` up (`4502.33 Mbps`, 1st rep had a 1 s stall at `2.784 s`; reps 2–3 `1.774 / 1.777 s`) — vs 4-vCPU Linux guest `0.678 s / 2.166 s`.
  - `slirp` 1 vCPU: `2.083 s` down (`3840.77 Mbps`, best `1.945 s`) / `6.127 s` up (`1305.75 Mbps`) — vs pre-Batch-1 `3.858 s / 6.579 s` and Linux guest `1.242 s / 5.047 s`.
  - Evidence: `build/net-speed-bench/1gb-isolate/batch9-{passt,passt-4vcpu,slirp}/`.
- **Implemented across Batches 1–9**:
  - Sealed-`memfd` shared-memory stream RX+TX ring (`NET_BROKER_OP_STREAM_SLOT_MAP`/`ATTACH`/`DETACH`/`WAKE`, `512 KiB` RX + `512 KiB` TX, deleted obsolete `0x8012..0x8014` `STREAM_TX_*`).
  - `DVM` scaled to `256` slots (`2 MiB` `RSDVMNT2` aperture), `recvmmsg`/`sendmmsg` directly targeting `BAR2` `iovec` + `4 MiB` `SO_RCVBUF` / `2 MiB` `SO_SNDBUF` + `POLLOUT` wake on TX backpressure (`driver-domains/linux/package/rustos-dvm-net/src/rustos-dvm-net.c`).
  - Sealed-`memfd` packet batch zero-copy aperture (`NET_BROKER_OP_PACKET_BATCH_MAP = 0x8019`) copying directly between `BAR2` and `netd` direct-map pages with stack-prefix Ethernet/IPv4 validation (`libs/driver-domain-protocol`, `kernel/io-manager`, `kernel/compat`, `services/netd`).
  - `netd` 4-lane `u64`/`u32` SIMD RX/TX checksums, pre-zeroed `TxStaging`, `ack_delay = None`, and asymmetric TCP buffers (`512 KiB` RX / `1024 KiB` TX + `64 KiB` stream TX wake).
- **Remaining / unverified at pause**:
  - Single-stream saturation at ~`4.5–5.0 Gbps` stems from single-owner `netd` serialization + `1500 B` MTU software copy/checksum + DVM hop; reaching `10+ Gbps` requires multi-worker/flow sharding and/or LRO/GSO + offload.
  - `StreamRingHeader` arm/recheck lacks its own dedicated Loom/Shuttle row in `formal/ring-proofs.tsv`; semantic probes (`build/stream-tx/semantics.c`) and full `formal/verify-all.sh --profile pr` / 3-boot independent pairs have not been re-run on `batch9`.

## Network speed: reply-free TCP send experiment (2026-12-03)

- `RUSTOS_NETD_STREAM_TX=1` (signed build option, default off) enables a
  credit-backed kernel FIFO feeding netd. TCP stays in Ring 3; sender aliases
  pin the exact description, and synchronous send/FIN fences consume earlier
  accepted bytes. This does not eliminate copies. `credit-poll` additionally
  makes pure `poll(POLLOUT)` consult credit without a service reply, with an
  exact-token wake on renewed credit or retirement. Other interest masks and
  epoll retain netd queries.
- In three accepted uncaptured 1-vCPU slirp boots per mode, ordinary IPC vs
  FIFO-only medians for 1 GB were 3.902/4.126 s down and 6.676/6.653 s up.
  On upload, timed send brackets fell from 6.228 to 1.328 s, but poll brackets
  rose from 0.221 to 5.073 s and poll calls from 946 to 53,408; caller CPU
  rose from 1.794 to 1.907 s. This is a migration of elapsed wait, not a speed
  win. Server and guest checked all bytes. `stream-tx-off-3` transferred the
  bytes but failed the current-source trace check; replaced by `off-4`.
  Evidence: `build/net-speed-bench/1gb-isolate/stream-tx-{off,on}-*/`.
- Kernel tests (608), netd (138, one ignored), source contracts, and an
  enabled signed KVM probe passed. The probe verified partial sends, credit
  EAGAIN, EPOLLET rearm, dup/fork, bytes before half-close and send-after-FIN.
  `build/stream-tx/semantics-kvm.log` and `semantics-debugcon.log`.
- `credit-poll` also passed the functional probe (including blocking pure
  POLLOUT) at 1 and 4 vCPUs. Another three alternating accepted pairs gave
  IPC vs credit-poll 4.030/3.932 s down and 6.477/7.036 s up. Upload caller
  CPU fell 1.783→1.564 s, but wall rose 8.6%; this fails the throughput
  guardrail. Timed poll still accounted for 3.844 s and ~29k calls. Results
  in `build/net-speed-bench/1gb-isolate/stream-tx-paired-*/` precede the
  TAKE scratch lifetime fix. The fix prevents allocation failure on an
  already accepted prefix from turning the ready-level check into a spin.
  The final scratch version passed `cargo xtask check`, both native suites
  (608 kernel-compat; 138 netd, one ignored), source contracts, and the signed
  1- and 4-vCPU probes in `build/stream-tx/prealloc-semantics-*-kvm.log`.
  Throughput was not remeasured after that fix. Keep the transport opt-in;
  do not tune FIFO size to hide the shifted wait. The larger RX gap warrants
  independent owner/copy measurements; a future mapped TX path must remove
  broker copies and excess credit exchanges together. Multi-flow, SCM_RIGHTS,
  rare tails, WAN and the PR seal are not qualified.

## Network speed: distinguish passt partial ACK from link loss (2026-12-02)

- Prior exact-start matching overstated DVM/QEMU loss. The retransmit starts
  at a new byte boundary. `1gb-isolate/link-loss/check-spans.py` finds the
  original covering frame before the higher-sequence frames in all eleven
  stalls (seven old captures plus four new Linux virtio descriptor traces).
  The first ACK split a 1460-byte frame after 620–1128 bytes; only one or two
  ACKs at the partial boundary were visible, and the new-start retransmit
  arrived around 1 s later. Neither an absent sequence-start nor a successful
  relay send proves a packet was lost before the QEMU filter. New descriptor
  probes accepted the complete flows; the module and relay were restored and
  regular DVM artifacts re-signed and verified.
- On passt `2026_10_02.cba3570`, `tcp_data_from_tap()` queues a batch with a
  nonblocking host `sendmsg`. A short write advances only its accepted prefix
  and discards the suffix, queuing a two-copy ACK for recovery. In one trace the
  first partially ACKed frame was wholly inside the advertised window: prior
  edge was 291604 bytes past the eventual ACK boundary. The LOCAL/low-RTT
  fast path advertises `tcpi_snd_wnd` without the host socket queue-credit
  check used for other peers. The isolated backend candidate applies the
  existing send-queue accounting for those connections too. In a two-boot
  ABBA capture (one 1 GB upload and eighteen fresh 16 MiB uploads per boot),
  stock had 3/38 ~1 s upload gaps and the credit candidate 0/38. The 1 GB
  captured uploads stayed around 4.5 s in both variants.
- The final, pinned optional build is `tools/kvm-passt/`. It also saturates
  subtraction when scaled usable send-buffer credit is below queued memory.
  With the host application deliberately waiting 12 ms to read each upload,
  stock reproduced all 19 pauses and each stalled sequence matched an exact
  logged short-write boundary. The final patch gave 0/19; 16 MiB upload median
  1144.20 -> 110.74 ms, both KVM smokes accepted. The tracked wrapper also
  passed two clean uncaptured signed KVM boots: 1 GB 4.32/3.86 s and
  4.12/3.73 s down/up; all eighteen 16 MiB uploads per boot completed within
  93 ms. Slirp default, RustOS TCP timers and DVM artefacts are unchanged.
  Verification is local IPv4 stream mode, not a claim about WAN, vhost-user
  or every possible host load.
- Default slirp is an independent throughput constraint: the direct Linux
  guest using slirp spent 5.05 s on 1 GB upload vs RustOS 6.28 s. RustOS still
  made 111729 `send()` calls for that upload and 61258 `recv()` calls for the
  download. Most measured syscall wall is not copy-body CPU. The wake/clock
  changes do not remove these synchronous dispatches or the DVM data path;
  don't report a scheduler or throughput gain from the corrected tail alone.

## Network speed: netd correctness and wake coverage (2026-12-02)

- Netd now shares one epoch primitive for readiness broadcast and refund wake.
  It does not issue a Condvar wake without a registered sleeper. Deferred
  poll uses a single AcqRel runner/request latch instead of two SeqCst
  atomics. Worker reply transfer, owner publication, readiness enrolment and
  bounded TX staging are source-backed via `formal/ring-proofs.d/p3.tsv`;
  see the scope table in `docs/ai/ring-proofs.md`. Native regression: without
  TX credit an aborted TCP tuple and its port stay owned until reset staging,
  not just until an attempted egress. Graceful TIME-WAIT isn't reset.
- First-flight tests (`build/net-speed-bench/1gb-isolate/startup-loss/`) ran
  one 1 GB pair plus 18 fresh 16 MiB uploads. Under passt stream, two
  raw-frontier boots caught 7 ~1 s pauses across 38 uploads. The missing
  sequence was already successfully submitted through Linux AF_PACKET in
  each case, but only present at the QEMU Ethernet capture after retry.
  Missing spans were not in netd/DVM staging. The isolated PACKET_QDISC_BYPASS
  candidate still reproduced 4/38, including one smoke with no parked RX
  marker despite transfer completion; the candidate was removed and regular
  signed DVM artifacts rebuilt. The earlier after-raw inference matched
  packet starts rather than byte intervals; the section above supersedes
  the link-loss attribution. QEMU's passt vhost-user mode booted the relay
  but timed out at the TCP gateway check, even when pointed at the running
  local service on port 18765; it provides no alternate throughput or
  reliability evidence. Keep slirp as the default.
- Native netd 138 passed (one ignored); `lane_p3_concurrency` 12 tests and
  both serialized-pass model schedulers passed. `cargo xtask check` and
  source-contract check passed (source-contract warnings are in existing
  scheduler/pager code). Latest signed 1-vCPU image passed the 1 GB pair
  and all 18 fresh 16 MiB uploads on slirp and passt stream. Slirp
  4.07/6.28 s down/up; stream passt 4.45/4.40 s. No reliable end-to-end
  speedup was established for the wake optimization. The whole `lane_r3`
  passed 24 tests after repairing an unrelated stale rootd proof: it must
  race two cadenced inline fallbacks, not a dedicated forced kernel edge
  against a periodic fallback. No production rootd policy change or PR seal.

## Network speed: TX backpressure follow-up (2026-12-02)

- The apparent time in `Instant::now()` was not clock arithmetic. Alternating
  libc and raw `clock_gettime` at the owner site put ~23–42 µs into whichever
  syscall ran first; the second took only ~0.3–0.5 µs. A private, single-vCPU
  image bypassed that clock entry (<0.2% of wall) without a material throughput
  change (3.80/7.01 s down/up vs 3.88/7.14 s). The RX broker then took
  2.81/4.91 s (74%/70% of wall). The clock speedup candidate was rejected;
  the remaining investigation is scheduling across the first kernel crossing,
  not glibc, HPET, or sampling intervals. No diagnostic clock ships.
- TX keeps an unaccepted suffix in its existing bounded netd batch. While it
  is retained, neither new TX tokens nor ingress needing a reply token can
  jump ahead. The owner can park on the TX consumer cursor instead of RX
  and still service IPC and deadlines. The Linux relay sends one combined
  progress kick; the I/O manager checks credits relative to its own cursor.
  Aperture version 2 prevents pairing with a relay that cannot publish this
  wake. The lease transition retires cached RX/TX under the netd state lock.
- `cargo xtask check`, netd (137 passed, one ignored), I/O manager (89),
  driver-domain protocol (29), four selected Loom cases, the DVM network
  selftest, and the signed DVM rebuild passed. No PR seal was attempted.
- Clean single-vCPU 1 GB smoke (`1gb-isolate/tx-fixed-*`): slirp 3.76/6.48 s
  down/up; passt 4.55/3.51 s versus the earlier 3.51/9.18 s. The passt upload
  actually observed the TX-space wake while TX occupancy reached 64. A
  second clean 1-vCPU boot ran 3.99/3.65 s; 4-vCPU smoke ran 4.20/3.90 s
  (no matched 4-vCPU baseline or PR seal). Polling-only network smoke also
  passed (not a 1 GB measurement). The header-captured run had one
  ~1 s upload-start loss vs eight in the old
  instrumented capture. It was not accompanied by a demonstrated broker
  capacity drop; these capture images have different instrumentation, and
  the remaining loss point is unknown. The clean run had a separate ~1 s
  download-start gap; do not claim all passt stalls or a download speedup.

## Network speed: 1 GB isolation (2026-12-02)

- One local HTTP flow of exactly 1,000,000,000 bytes per direction; host and
  client independently checked bytes. Artifacts: `build/net-speed-bench/1gb-isolate/`.
  Native host loopback 0.438/0.473 s down/up. Without packet capture, direct
  Linux guest on the DVM kernel took 1.242/5.047 s (slirp), 0.824/1.561 s
  (passt). RustOS through the regular DVM took 4.450/6.607 s (slirp),
  3.510/9.176 s (passt), with a coarse ring sampler. One boot per cohort;
  host loopback is an upper bound, not a matched guest-stack baseline.
- Slirp TX is already slow in direct Linux; changing to passt without
  fixing RustOS's burst loss is not an upgrade. RustOS passt upload had five
  ~1 s gaps with both rings empty; a private owner profile independently
  captured ~18 s of recurring gaps and 262 frames not accepted by the TX
  broker during a 23.14 s upload, versus zero rejected in the profiled
  slirp upload. Low sampled steady-state occupancy does not rule out
  transient ring-full loss. Header-only capture plus per-rejected-frame
  sequence records (`profile-v2-passt`) matched **all eight** ~1 s pauses:
  the first TCP segment after each pause had been rejected by the TX broker
  and was never seen on the virtual Ethernet link before retransmission.
  The cumulative ACK was still at precisely that byte and no zero-window
  ACK was observed. Fix the TX handoff to reserve/backpressure transport
  capacity before smoltcp commits a send; do not mask this by making the RTO
  shorter or increasing the ring size.
- A second profile (`profile-v2-slirp`) measured owner turns at 3.51 s of
  3.97 s download and 5.85 s of 6.80 s upload (elapsed durations, not CPU).
  Request dispatch plus reply were only 0.16/0.27 s. Inside the owner turn,
  the measured ingress/egress stack path took 0.83/1.32 s; readiness scans,
  readiness publication, and condition-variable wakes were small. RX broker
  copies/refills contribute 0.46/0.59 s within the measured stack span.
  Upload drew ~687k RX frames in slirp (mostly ACKs), versus ~117k in the
  first passt profile.
- The bracket immediately around `StdInstant::now()` closed the remaining
  wall-time gap (`profile-v3-slirp`). Download: **2.958 / 4.615 s** (64%;
  71,687 reads, mean 41.3 µs elapsed). Upload: **4.368 / 7.038 s** (62%;
  162,148 reads, mean 26.9 µs elapsed). The actual stack poll was
  0.963/1.362 s, and dispatch plus reply just 0.221/0.311 s. These are
  nested wall spans, not additive CPU costs. The image calls glibc
  `clock_gettime(CLOCK_MONOTONIC)` for `Instant::now`; the boot selected
  invariant TSC, not HPET. The split between libc, kernel clock syscall
  and scheduling in that span was not measured. First isolate those
  layers, then consider a validated Ring 3 monotonic fast path or sharing
  an authoritative sample across decisions without lengthening deadlines.
  KVM checks and byte-count guards passed. All private source overlays
  restored byte-for-byte; no production code change in this investigation.

## Network speed: split packet processing (2026-12-02)

- Current implementation separates bounded ingress and egress stages in the
  single `netd` owner. One RX slice uses the existing broker record bound;
  TCP terminal observations retain ingress order, and ACK/data TX flush on
  batch capacity or turn end. ABI, scheduler wake ownership and DVM relay
  behavior are unchanged. The trial zero-budget IPC send offer was reverted
  (default slirp 4 MiB upload 58.32→58.60 ms in the paired single boots).
- Two isolated 2 ms ACK builds under passt gave 55.74 and 55.92 ms per
  4 MiB download (three samples each), vs 159.67 ms with 10 ms. Data-to-ACK
  p95 went from ~9.5–10.4 to ~1.4–2.4 ms; the ratio of pure ACKs to data
  frames stayed ~4–6%, not the ~100% of immediate ACK. Kept delayed ACK;
  did not sweep shorter delays or resize rings. New and buffer-resized TCP
  sockets share a factory so they cannot silently fall back to 10 ms.
- Private DVM relay instrumentation (`net-plan/dvm-profile`) sampled
  `PACKET_STATISTICS` after each quiet-separated large flow. Six flows per
  backend: zero AF_PACKET drops, truncations, and raw TX failures in both
  slirp and passt. Passt did hit the RX-full branch on some downloads, but
  without loss in these samples. These runs do not localize the earlier
  rare one-second upload retransmission. Diagnostic source restored
  byte-for-byte and the regular DVM release artifacts re-signed/verified.
- Clean single-vCPU KVM, three 4 MiB samples per boot: slirp control
  down 37.03/35.47 ms, up 57.77/56.78 ms; final passing boots down
  31.36/32.08 ms, up 55.76/66.54 ms. One additional boot finished every
  transfer (down 29.72 ms, up 57.07 ms) but failed smoke before its 55 s
  deadline because `dvm-network: RX doorbell woke packet waiter` was absent.
  The identical image passed on retry; the required evidence was not relaxed.
  Passt control 159.67/44.77 ms down/up vs final 51.33/33.89 ms. The four-vCPU
  slirp smoke passed (29.82/57.54 ms); no matched four-vCPU control. The slirp
  upload target and three independently paired boots are not established.
  Do not claim that the synchronous TX contention was removed.
- `cargo xtask check`, `cargo test -p netd` (135 passed, one ignored), and
  `git diff --check` passed. `formal/selftest.sh` failed on current SMP
  source-conformance requirements (e.g. missing `NEXT_DEADLINE`, scheduler
  dispatch/cohort sequence checks); see `net-plan/formal-selftest.log`.
  No PR seal, matched concurrent-flow, or WAN qualification. Next design
  work is to decouple stream bytes from synchronous IPC, retaining the IPC
  control path and explicitly specifying writer ownership, credit, readiness,
  FIN/RST and revoke. Do not try another ACK or packet-budget sweep.

## Network speed: bottleneck isolation (2026-12-02)

All new runs are local 4 MiB, 1 RustOS vCPU, with probe output off the timed
path. Data and private signed probe images are under `build/net-speed-bench/`.

- **Upload on default slirp:** paired kernel/owner TSC stamps in
  `bottleneck/top-slirp` locate the wait before netd starts the next IPC
  receive. For 64 sampled sends, that interval is 73.2% of synchronous IPC
  wall time (median 28.6 µs); 98.9% of it overlaps the owner's preceding
  `run_readiness_turn`, not the previous reply. Handler-to-reply is only
  1.6 µs median. This is serialization of packet turns with synchronous
  stream requests, not measured IPC-copy CPU. Repeated on passt: 67.6% of
  IPC time is pre-receive, 98.5% overlaps the stack turn (23 sends).
- **Download under passt:** same-image slirp/passt ABBA (`1-slirp` through
  `4-slirp`, all accepted) negotiated no WS / WS 8 on the SYN-ACK; down
  flight ceilings ~64 / 128 KiB. Median download nevertheless went
  36.71→155.07 ms (6 samples each). A direct Linux guest with the same
  kernel, server and backends measured 22.91 / 25.48 ms (one boot each),
  ruling out a similar passt-alone regression in that control. RustOS's
  passt traces repeatedly wait ~10 ms for the receiver ACK; after the ACK,
  the next burst comes in ~0.1–0.7 ms. A 64 KiB receive buffer on netd
  did not fix this: 128 / 64 KiB medians were 194.31 / 242.18 ms in the
  same `top-passt` boot. RX ring reached 64 four times in the coarse
  sampler; full-ring intervals do not explain the ~10 ms periodic gaps.
- **Delayed-ACK causal check:** the private `bottleneck-ack0` image disabled
  only smoltcp's default 10 ms delayed ACK relative to `bottleneck-top`.
  Passt down 221.17→49.33 ms median (six per side, feeding the same
  interleaved 64/128 KiB probe); the recurring ~10 ms pauses disappeared
  in pcap. Slirp down 33.59→37.08 ms, inside the measured ranges, so do
  not globally disable delayed ACK on this evidence. Passt still had a
  roughly 1-second upload retransmission tail in each arm; the exact loss
  point is unproven. Next test a short/adaptive ACK policy for interactive
  and burst-end traffic, then verify throughput, ACK count, fairness and
  WAN. For default slirp upload, test bounded RPC/stack interleaving or
  shared byte queues to avoid one scheduling dependency per send.
- Removed all private guest hooks and ACK overrides from the source. No
  product TCP policy or Linux relay change in this follow-up. The ABBA,
  buffer and ACK probe KVM runs all exited zero and observed both
  doorbells. No new SMP/WAN or formal PR seal evidence.

## Network speed: direct RX follow-up (2026-12-02)

- Implemented the exact-netd bounded IPC receive with RX enrolled on the same
  scheduler arm, removed the user relay thread, and kept the polling-only
  fallback separate. The first candidate failed under real traffic: the
  ring and kernel trace showed immediate `-EAGAIN` with queued RX, but libc
  collapsed it to `-1` and netd applied 1→2→…→100 ms receive backoff. Raw IPC
  result handling fixed it; both MSI-X directions were then observed in KVM.
  The stack now takes one clock sample per poll budget and flushes ACKs with
  the TX batch on capacity or turn end. Exact lease retries don't retire
  valid buffered frames. See `abi/driver-domain.md` for the contract.
- Evidence is under `build/net-speed-bench/`: `direct-control{,-2}` and
  `direct-release{,-2}` are two 1-vCPU boots per side, three 4 MiB local
  samples per boot. Pooled down 30.41 → 37.79 ms, up 51.23 → 69.19 ms.
  An earlier clean candidate (`direct-final`) ran at 24.06 / 45.15 ms; do
  not claim a repeatable throughput speedup. The 4-vCPU release benchmark
  and 1-vCPU explicit polling-mode traffic smoke passed. Public WAN samples
  are not repeatable A/B evidence.
- `direct-fixed-profile` shows download owner CPU ~3.10 µs/data frame vs
  ~3.94 in the earlier control; clock ~0.21 µs/frame, RX broker ~1.07,
  ACKs/flush 1→3.95. Upload: ~46% empty RX broker calls; TX batches ~3.24
  frames and zero recorded TX drops in the selected windows. In the warm
  six-sample 16 KiB upload sweep, 41.17 ms wall and 36.30 ms inside the
  client kernel's synchronous netd IPC scope (overlapping netd packet work
  and scheduler wait, not pure IPC CPU). Decode ~0.29 ms. 4/16/32 KiB write
  caps: 52.01/41.17/44.62 ms and ~1025/620/600 sends. Increasing write size
  above 16 KiB does not remove the short sends. The 16-vs-64 ingress-turn
  A/B (`direct-cpu16-*` vs `direct-cpu-profile-*`) tied in two boots per
  side; kept 64.
- Wire (`direct-release*`, slirp): down peaks at ~64 KiB in flight and
  spends much of the transfer near that ceiling; up peaks at one MSS with
  many intervals of no data outstanding, so it is not the same window
  bottleneck. Next compare the same image against passt/tap before tuning
  download ACK pacing. For upload, prototype a bounded shared stream data
  plane, with IPC for control and revocation, rather than widening the
  existing message. For netd CPU, measure/reduce empty RX calls before
  widening the DVM ring or adding GRO.
- Boot-to-benchmark debugcon bytes (same ~45 s; no stage dumps yet) fell
  from 217–218 KB to 138–141 KB. The 1 s UI heartbeat retained acceptance
  fields and shrank from ~1011 to ~352 wire bytes. Nonrequired trace records
  remain available with opt-in tracing. The preemptible background writer
  drains up to 32 records per turn (was 8); raw QEMU `0xe9` is still a
  single-byte chardev path. No required-milestone-loss marker in these runs.
- `direct-log-profile` used an ABBA run in one boot (six 4 MiB samples per
  mode/direction), exact writer task ID 1, and raw port byte counters. With
  interleaved client output the writer occupied a median 8.26 ms down /
  17.13 ms up; buffering client records outside the timed work made that
  0.07 / 0 ms. Wall 38.75→38.16 ms down, 67.62→60.10 ms up in that one
  boot. Do not count log CPU as a network data-path cost or turn its removal
  directly into wall-time savings. The default private probe now defers its
  output until after measurement. Removed all guest TEMP-STAGE hooks and
  the former 20-second completion delay. The final clean 1-vCPU run
  (`direct-quiet-final`) passed both doorbell checks and all samples: local
  4 MiB down/up 34.63/63.67 ms (3/3 each), 1 KiB 1.25/1.17 ms (5/5 each).
  This is a different logging regime from the original control, not a new
  matched speedup claim.

## Network speed: open items (2026-12-01, historical)

Closed and removed from this file: doorbell default, pagerd busy loop, relay
warm-poll, the 4-vCPU boot flake (`claim_mapping` stale free-list `next`,
150/150 boots after the fix, regression test in the ledger tests), and the
4 ms PIT tick.

Timer (2026-12-02): the PIT/PIC clockevent is deleted. Every CPU, BSP included,
runs one-shot LAPIC TSC-deadline (`kernel/hal/src/arch/timer.rs`); the BSP edge
is min(quantum end, next sleeper-registry due), and a CPU registering an
earlier sleeper kicks the BSP with vector 0xe3. Quantum is
`QUANTUM_NANOS` = 4 ms measured from the handler's own TSC read; no grid.
Boots on this tree before the `ipc_call_admission` fix below: 1 vCPU 1/1,
4 vCPU 56/56 + one failure (below), 8 vCPU 10/10. Bench (1 vCPU, doorbell,
`timer-1201`/`timer2-1201` vs `final-1201`): local 1 KiB down 2.9 -> ~1.0-1.3
ms, WAN 1 KiB up 23.7 -> ~18 ms, WAN 25 MB down 229 -> 241-247 Mbps, WAN 25 MB up
209 -> 199-236 Mbps (noisy), host Linux ~302-315 Mbps down.

- 4-vCPU failure (1 in 72 boots): mmap returned ENOSPC from
  `ipc-donation-handoff-refused`. `refused_wake_can_keep_delivered_reply`
  read queued/received/answered request state in the reverse of its
  transition order, so a receiver taking the request between two reads made
  every read false and the call was cancelled under its receiver. Reordered
  to transition order; after it, rebuilt tree boots 5/5 at 4 vCPU and 5/5 at 8 vCPU
  (small sample; the failure was 1 in 72).
- 1-vCPU bench boots (and half of plain 1-vCPU boots) no longer print
  `dvm-network: RX doorbell woke packet waiter`, so `BENCH_DOORBELL=1` runs
  exit 1 after completing all samples. The marker needs netd parked when the
  IRQ lands; the 4 ms PIT tick used to make that deterministic. Traffic is
  fine (`dvm-network-traffic-ready=true`); use `BENCH_DOORBELL=0` for 1 vCPU
  or drop the marker gate.
- MTRR/PAT root cause (2026-12-02): the DVM's ivshmem BAR2 sits at 0xf0800000,
  inside the firmware's uncachable MTRR range (0xc0000000-0xffffffff). Linux
  `pat_x_mtrr_type()` downgrades the relay's write-back mapping to UC-, so each
  1440-byte frame cost 38-70 us of uncached accesses (RustOS's own WB mapping:
  ~0.12 us). `board/overlay/etc/init.d/S11rustos-dvm-aperture` now disables any
  uncachable MTRR reg overlapping a 1af4:1110 BAR2 before the relays start
  (non-fatal; safe because KVM ignores guest MTRR for coherent-DMA guests).
  Not yet checked: whether the dvm-block/display relays gain from it.
- Same-slirp comparison (1 vCPU RustOS vs Linux guest with the same DVM kernel
  and `-netdev user`), local server, after the aperture fix: 4 MB down 30 ms
  (1.1 Gbps) vs Linux 7.4 ms (4.6 Gbps); 4 MB up 50 ms (650 Mbps) vs 25 ms
  (1.3 Gbps); 1 KiB ~1.9 ms vs 0.77 ms. WAN is internet-limited and at parity
  (slirp's SYNACK carries no window scale, so a guest-to-WAN TCP window is
  64 KiB): 4 MB down RustOS 120-176 ms, Linux 147-149, host 138. Cloudflare
  throttles repeated 25 MB downloads (http=71), so interleave A/B runs.
- Tried and dropped: re-polling at once after an ingress burst instead of the
  1 ms `MIN_WAIT` (local 4 MB down 30 -> 30 ms, 1 KiB unchanged), so the wait is
  not the gap. What remains is CPU per frame on one vCPU: RustOS consumes ~6 us
  per RX frame versus ~4.8 us for slirp to produce one, plus one
  `SYS_RUSTOS_NET_BROKER` call, `poll_one` (two `Instant::now`), and a
  relay-thread -> condvar -> worker -> request-worker hop chain per burst.
  Next: batch broker receive/transmit (`kernel/io-manager/src/io/dvm_network.rs`
  copy loops are 4-byte volatile), `recvmmsg`/`sendmmsg` in the relay, and a
  sub-ms sleeper registry. Profile with the pcap + ring-sampler tools before
  choosing; the per-frame split has not been measured inside netd.
- Sleeper registry (2026-12-02, closed): deadlines are `rtc::Deadline`, monotonic
  nanoseconds, in the registry and in every timeout caller (IPC reply, futex,
  poll/epoll/select, local fd/unix, block/input/app-buffer/gpu brokers, Win32
  sync, nanosleep). `ticks()` stays the 1024 Hz accounting stamp. 1-vCPU bench
  (`dl-1201` vs `poll0-1201`): nanosleep(200 us) mean 1952 -> 255 us (Linux
  ~260), nanosleep/poll(1 ms) 1951 -> 1027 us, local 1 KiB down 2.0 -> 0.80 ms
  (Linux 0.77), local 1 KiB up 1.76 -> 1.2 ms, local 4 MB down 30 -> 24.3 ms
  (Linux 7.4), up 52.8 -> 45.6 ms (Linux 25). Boots 3/3 each at 1, 4, 8 vCPU;
  kernel-hal 14 and kernel-compat 605 lib tests, `cargo xtask check` pass.
  Not run: `formal/verify-all.sh --profile pr` (formal strings for renamed
  `arm_sleep_waiter_until`/netd wire-deadline test were updated; only
  `formal/run-source-conformance.sh` and `cargo xtask check` were executed).
  The `deadline_tick` variables were renamed to `deadline_at` with their formal
  anchors.
- Local 4 MB CPU split (2026-12-02, 1 vCPU, per-slot `settled_cpu_ns` read at
  phase start/end through temporary clock ids; instrumentation removed). Wall
  ~28 ms down / ~50 ms up: kernel boot task (the CPU's idle loop, tid 1, slot
  16) 25-30%, client 16%, netd 46-48% (six threads: four request workers at
  ~2.3 ms each down / ~4.5 ms up, readiness worker, packet relay). Earlier
  sampling saw only three netd threads and wrongly concluded netd was ~18%;
  that conclusion and the "batching saves <=8%" bound are withdrawn. The
  debugcon task is not the cost (0-2 turns per phase). Per request:
  `recvfrom` ~70-80k cycles, `sendto` ~68k cycles, because
  `handle_inet_recv_in_state`/`handle_inet_send_in_state` run
  `stack.poll_budget(8)` before and after the copy (resp. 4 and 16) under the
  global net-state lock, i.e. the request thread does the ring RX/TX itself.
  Client: ~330 recv + ~30 poll calls down (12.7 KB each), ~600 send + ~40 poll
  calls up (7 KB each). Per-frame RX broker syscall ~4k cycles, TX ~7k.
  Hoisting clock reads in `inet_stack.rs` gave no gain (down 22.1/24.0 vs
  24.5/25.6 ms, up 33.5/40.7 vs 43.2/45.1) and was reverted.
  Linux parity (7.4 / 25 ms) needs roughly a 4x cut of the whole path; removing
  broker syscalls alone is ~6 of 28 ms. Candidate stages: (1) one packet pump
  instead of poll_budget in every request thread, (2) map the DVM ring into
  netd (copy-then-validate in ring3) so RX needs no syscall and TX one
  doorbell per batch, (3) fewer client round trips (larger recv/send, direct
  socket data path), (4) drop the 4-worker request pool on 1 vCPU.
- Stage profile of the netd data path (2026-12-02, 1 vCPU, rdtsc around each stage,
  3.99 GHz TSC, diagnostics removed; wall inflated ~20% by the counters). 4 MB down:
  broker RX ~5.8k cycles/call (3390 calls, 5.0 ms), TX ~8.6k (1510 ACKs, 3.3 ms).
  4 MB up: RX ~5.5k (4476 calls, 6.1 ms; only ~1450 are ACK frames, the rest return
  empty), TX 13-15k (2807 data frames, 9-10 ms). A `recvfrom` op is ~100k cycles,
  of which the inline `poll_budget` calls are ~93k (60k before, 33k after the copy)
  and lock+copy ~5k; a `sendto` op is ~83-130k with ~6.8 RX syscalls in its
  pre-poll. So the request threads are not duplicating work: per-frame broker
  syscalls are the cost (down ~24% of wall, up ~24%), smoltcp itself <1k/frame.
  Consequence: consolidating the packet pump or shrinking the request-worker pool
  would save well under 1 ms of 28; do not do it for speed. Real levers are the
  per-frame broker cost (syscall + lease lock + 4-byte volatile copy of a frame
  another core just wrote, ~23 cache-line pulls), empty RX polls on upload, one
  doorbell per TX frame, and frame count (no GRO/TSO between relay and netd).
- Broker batching (2026-12-02, uncommitted): `SYS_RUSTOS_NET_BROKER` ops 0x8002/0x8003
  (single frame) are replaced by `PACKET_TX_BATCH`/`PACKET_RX_BATCH` (<=16 frames per
  call, record format and ordering in `docs/ai/abi/driver-domain.md`), `rep movsb`
  slot copies, one doorbell per TX batch, netd `BrokerDevice` RX buffer with a
  session generation and a TX batch flushed once per `poll_one`. Same-session 1-vCPU
  A/B (`dl-1201` baseline vs `s2b-1202`): local 4 MB down about -20%, up about
  -15%. Kept. Not reached: Linux parity (7.4 / 25 ms), ~3.5x still.
  Measured and dropped (`s3-1202`, `s2-1202`): skipping the inline `poll_budget` in
  recv/send (netd "pump only" model) was 10-15% SLOWER, because the inline poll
  avoids a relay -> worker -> request-thread hop on one vCPU; the "consolidate the
  pump" advice above is therefore withdrawn, not just "not worth it". The up-direction
  TX batch is mostly size 1 for ACKs since each poll turn flushes.
  Unverified: `formal/verify-all.sh --profile pr`, multi-vCPU boot of this change,
  2 vCPU, `--host-cpu-pressure`, kernel unit tests for `transmit_batch`/`receive_batch`.
  Not started: relay GRO + netd large segments (needs protocol v2: RX slot size and
  BAR2 are powers of two, separate RX mtu, validate limits, smoltcp RX checksum off,
  Linux uio + relay C change, xtask ivshmem sizing, formal specs; the gain depends
  on the real GRO merge ratio through slirp, which is unmeasured), mapping the ring
  into netd (security-boundary change), kernel fast return for empty RX.
  `services/netd/src/netlink.rs` `NetlinkState::family` is a pre-existing unused
  method (dead_code warning, untouched here).
- GRO merge ratio (2026-12-02, measured; temporary relay patch removed): with GRO on
  `eth0` in the DVM and merged skbs re-split to MSS frames (correct checksums, so
  traffic kept flowing), the local 4 MB download phases carried 9984 skbs for 16230
  wire segments = 1.63 segments per skb (5183 single, 4125 pairs, 558 of 3-4,
  90 of 5-8, 15 of 9-16, 13 of 17+). Whole run 1.09 (mostly unmerged ACK/small traffic).
  So relay GRO caps frame-count reduction at ~38% for downloads (and it grows only if
  the consumer gets faster, since merging needs frames queued per NAPI poll). That is
  not the ~3.5x gap, so protocol v2 (larger RX slots, BAR size, Linux uio/relay,
  smoltcp checksum off, formal specs) is NOT justified by this alone. Upload-side
  TSO is unmeasured. Not claimed: that GRO has no value; only that it is bounded.
- netd structural review (2026-12-02, code read + web, nothing implemented): tuning
  inside the current shape tops out near what batching gave. Structural items, by
  evidence: (1) data plane is one synchronous IPC per send/recv (32 KiB payload
  copied into the request and the reply, `inet_tcp.rs` `handle_inet_*_in_state`);
  sDDF/LionsOS use shared SPSC queues + empty->non-empty notification only, and
  Fuchsia keeps FIDL for control and a zircon socket for data. (2) one global
  `NetState` mutex with 4 request workers + readiness worker + relay thread +
  blocking workers; request threads do ring RX/TX themselves, so a burst costs
  relay -> condvar -> worker -> request-thread hops. The stage-3 test removed the
  polls but kept the threads, so it did not test a single stack-owning thread.
  (3) packet path copies: relay->ring, ring->kernel batch buffer, ->smoltcp rx,
  ->IPC reply, kernel->client. (4) no multi-source wait (IPC endpoint + packet
  doorbell), so a relay thread exists only to turn the doorbell into a condvar.
  Smaller: smoltcp `DeviceCapabilities` leave checksums on both ways, one
  `poll_ingress_single` per frame. GRO is bounded at ~38% (above).
- netd polling rewrite (2026-12-02, uncommitted, builds, 141 netd tests pass):
  one stack-owner thread (`serve_request_loop(endpoint, owner=true)`) does the
  bounded IPC receive and `run_readiness_turn()`; producers wake it with
  `notify_endpoint` and bump `INET_WORK_SEQ` (`OwnerTurns` in `service_loop.rs`);
  `NETD_REQUEST_WORKERS = 1`; blocking callers wait on the state epoch bounded by
  their own deadline (no retry backoff, no request-path `poll_budget`; connect
  uses `settle_local(8)`); 100 ms backstop only. Only the `netd-packet-wait`
  relay thread remains besides the owner. Multi-vCPU effect of one owner and one
  request worker is UNMEASURED. A/B against the pre-rewrite build is
  inconclusive (same-source builds differ 30-50 ms per 4 MiB download), so no
  speed claim is made for the rewrite; earlier "worse/+9%" readings are withdrawn.
- Bottleneck measurement (1 vCPU, local 4 MiB download x3, wall 86-99 ms, temporary
  rdtsc/ns probes, since removed). The owner's `run()` turn was 69 ms wall but only
  ~19-24 ms of it is netd code: `poll_budget` 16.5-21.6 ms over ~9,700 `poll_one`
  (RX syscall 4.4 ms, 2,888 calls, 8,539 frames = ~3 frames/call; TX flush 4.1 ms,
  4,446 calls, ~1 frame/call; smoltcp ingress ~2.4 ms; egress 1 ms; maintenance
  2 ms), `observe_tcp_states` 0.06-0.3 ms, `poll_delay` 0.3 ms, lock acquire
  ~0, guard drop ~1 ms (522 readiness publications, 0.45 ms), notify+relay ~1-1.6 ms.
  The other ~50 ms (m0 probe: 52 ms download, 98 ms upload) elapsed at the first
  `monotonic_nanos` syscall of the turn, i.e. between the owner waking and it
  running: run-queue wait while other threads (client, relay, kernel work) hold
  the single vCPU. Not established: which thread or kernel path consumes that
  time. Netd compute is ~25% of download wall, so shaving `poll_one` alone cannot
  reach parity. Upload is TX-bound: TX flush 12-13 ms with 1 frame/call
  (`poll_one` flushes per frame, defeating TX batching).
- CPU occupancy (1 vCPU, `BENCH_LOCAL_BYTES=67108864`, kernel
  `kernel-scheduler-top-N` 1 s windows; each window holds one down+up rep, ~1.06 s,
  so down and up are not separable): netd pid 36 (main tid = owner) 340-353 ms
  (~33%), bench client pid 214 ~183 ms (~18%, matches `cpu_us` 70+125),
  pid0/tid0 60-94 ms and pid0/tid1 183-242 ms (kernel tasks; tid0 is the root idle,
  tid1 is NOT identified), the other ~250 ms is spread over tasks outside the top 4.
  The same pid0 tasks take ~450+~310 ms of a quiet window. So the vCPU is not
  saturated by netd + client (~50%), and the owner's CPU use matches its turn
  compute, not the 52-98 ms m0 gap. NOT established: who runs during that gap
  (needs a dispatch trace: per-switch tid + TSC over one 4 MiB download) or whether
  host-side vCPU steal contributes. Top-4 windows cannot answer that.
- Dispatch trace (temporary `lane_account` ring + per-turn debugcon drain stats,
  all removed): in 45-49 ms of a 4 MiB local download the root idle task never ran;
  netd owner (pid36/tid36) 14-16 ms, client 7-8 ms, and pid0/tid1 15.7-20.6 ms in
  30-53 slices (median ~400 us, max ~1 ms), preceded by tasks 0.2-0.4 and followed
  by the netd relay thread. pid0/tid1 is probably `nucleus_debugcon_task` (first
  `Thread::new` in `executive/boot.rs`), not confirmed. Drain stats: one 46 ms turn
  with 8 records / 903 final-batch bytes (trace-1402); 6 turns / 1,990 bytes in a
  window after a 150 ms settle sleep (settle-1403, rep 2 was SLOWER, 56.9 ms vs
  40.9 / 32.9); a rep-3 window with 0 completed drain turns still had 13 ms of
  pid0/tid1. So the "bench's own output drains into the next phase" hypothesis is
  refuted, and the "~20 us/byte" figure was only 18.6 ms / final-batch bytes
  (mid-batch flushes uncounted), not a measurement. Open: what pid0/tid1 does
  while running, true per-byte cost of `rep outsb` to QEMU debugcon (web: one
  chardev write per byte, userspace PIO exit ~1.5-6 us), and who emits the steady
  output (uiserver chatter is a candidate). Next: reduce logging in
  `config/rustos.toml` and defer client output, then rerun.
- debugcon cost and what changed (2026-12-02, uncommitted). Measured at boot on this
  host: writing 1 KiB through port 0xE9 took 40-100 ms regardless of method
  (`rep outsb` in chunks of 1..1024 B and a plain `out` loop were all in that
  range; single-sample, preemption included), i.e. tens of us per byte, because
  every byte is a QEMU userspace PIO exit plus a file write. pid0/tid1 is
  `nucleus_debugcon_task` (first `Thread::new` in `executive/boot.rs`). The bulk of
  the steady output was kernel milestones, ~330 B each: the scheduler's ~30 rows
  every second (`drain_scheduler_runtime_profile`) and the pager census (7 rows
  every 256 refill passes, ~4/s). Fixes: statistical profile rows are rendered
  only under `rustos_scheduler_phase_profile` (divergence, long-blocked, budget
  exhaustion, unresolved-candidate and domain-refusal rows stay unconditional);
  `record_anonymous_fault_census` emits only when a counter moved, else every 64th
  call; the drain task runs at weight 10 (load ~88/1024) instead of 100. Result:
  the debugcon log of the same smoke went from 1.30 MB to 0.27 MB. The effect on
  throughput is NOT established: one run after the change gave local 4 MiB down
  41 ms / up 66 ms with client `cpu_us` 8/13 ms, no better than earlier builds
  and inside the 30-50 ms build-to-build spread. `kernel-scheduler-top-N` rows are
  gone from default builds (enable `[telemetry.scheduler] phase_profile`).
- netd TX (superseded the per-RX-batch flush above): `poll_one` now drains
  `poll_egress` until it reports nothing (<= `NET_BROKER_BATCH_MAX_FRAMES`
  iterations; smoltcp emits one segment per socket per call) and flushes once per
  turn, so download ACKs leave immediately and bulk upload fills a TX batch. 141
  netd tests pass. Bench `burst-1`: local 4 MiB down 41 ms / up 67 ms - no change.
- Wire analysis (pcap at the QEMU netdev, `build/net-speed-bench/*/wire.pcap`;
  analysers in the session scratchpad): slirp ignores window scaling, so a flow
  has <= 64 KiB (~45 segments) in flight. In a local download the sender stalls
  with ~64.8 KB in flight for 0.5-1.1 ms until the first ACK; segment->ACK
  p50 ~240-310 us, p90 ~1.1-1.2 ms, p99 1.7-3.3 ms. The ACK for the last frame of
  a burst leaves only after netd consumed the whole burst (~45 frames), which
  matches ~14 us per segment of RustOS RX processing (2,900 segments in ~41 ms)
  better than relay wake latency. Upload in-flight stays ~1 MSS because the ACK
  returns faster than RustOS produces the next segment (p50 gap 9-12 us); it is
  not window-gated. Earlier claims withdrawn: "bench output drains into the next
  phase", "~20 us per debugcon byte", and the polling-rewrite A/B claims.
- DVM relay (`rustos-dvm-net.c`): in doorbell mode the relay now keeps servicing
  TX and RX without sleeping for `ACTIVE_SPIN_NS` (500 us) after any frame moved
  (doorbell stays disarmed meanwhile). Bench `spin-1` (single run, no A/B): local
  1 KiB 2.2 -> 1.2 ms, local 4 MiB unchanged (down 41.8 / up 63 ms), WAN 25 MB up
  1974 -> 1395 ms, down 1146 -> 970 ms; run-to-run spread is large, treat as
  indicative. Costs one DVM vCPU only while traffic moves. Rootfs rebuilt with
  `make dev-net && make rebuild-net`.
- Where the local 4 MiB time goes is still unproven; the leading hypothesis is
  per-segment netd RX cost (~14 us: broker call, smoltcp ingress, socket copy,
  IPC to the client in <= 32 KiB chunks). Next step is per-segment CPU
  attribution inside netd (not another end-to-end bench).
- RX ring mapping and batched ingress were NOT done: RX is
  ~1.5 us per call, 2,888 calls per 4 MiB download (~5% of wall, no empty calls),
  so the measured gain would be at most a few percent against a new kernel ABI.
  Ring depth (64 x 2 KiB) and the request path stay unmeasured hypotheses.
- Candidate follow-ups (none done): read-only RX cursor to skip empty RX calls; find what holds the CPU
  during the owner's wake-to-run gap (per-thread CPU accounting on 1 vCPU).
- netd structure / unimplemented performance audit (2026-12-02, read-only review plus
  web search; nothing here is measured unless stated). Evidence: C = read in code,
  M = measured this session, W = web claim, H = hypothesis.
  1. No per-stage cost accounting inside netd (C). The ~14 us/segment (M, 4 MiB in
     ~41 ms) cannot be attributed; every other item is ranked without it.
  2. `BrokerDevice::capabilities` leaves `ChecksumCapabilities` at default (C):
     smoltcp checksums every TX frame and verifies every RX frame in software, on
     a private shared-memory link whose peer is a local relay.
  3. Frame granularity: MTU 1514, 64 x 2 KiB slots, relay disables GRO and uses no
     `PACKET_VNET_HDR` (C). Every 64 KiB window is ~45 frames through each layer.
     smoltcp 0.13 has no GSO/TSO/GRO. Under the slirp bench backend segments are
     <= 1500 B anyway (slirp does no GSO), so this only pays with GRO in the DVM
     guest or a tap/vhost/passt backend (H).
  4. Copy count on the RustOS side of a download: ivshmem slot -> kernel batch ->
     netd batch buffer -> smoltcp RX buffer -> IPC reply payload -> client (C);
     TX is the mirror plus a `TxBatch` record copy. RX ring mapping was rejected on
     call-count grounds (~5% of wall), which did not count the copies (H).
  5. One stack-owner thread, `NETD_REQUEST_WORKERS = 1`, global `NetState` mutex:
     client IPC, RX, TX and timers are serialised (C). No data-plane/control-plane
     split and no client-visible shared socket buffer; payloads move in <= 32 KiB
     IPC replies (128 round trips per 4 MiB).
  6. Loopback frames are `Vec<u8>` allocations pushed through the whole stack
     (`loopback_rx: VecDeque<Vec<u8>>`) (C); no in-memory TCP loopback fast path.
  7. Relay does one `sendto`/`recv` syscall and one stack-buffer copy per frame (C):
     no `sendmmsg`/`recvmmsg`, no TPACKET_V3/AF_XDP ring.
  8. Ring depth 64 slots ~ one slirp window (45 frames); a full RX ring makes the
     relay stop reading the raw socket (C). Effect unmeasured; bigger rings need a
     larger BAR aperture (512 KiB today, 266 KiB used).
  9. Backend: libslirp's 64 KiB window is a known throughput cap (W: passt bug 74
     comment, libslirp MR 105 on TCP_SND/RCVSPACE); throughput = 64 KiB / ACK RTT
     (M: p50 ~240-310 us). passt (QEMU netdev, vhost-user) and tap are the usual
     faster backends (W); a bench on tap/passt would separate stack cost from
     backend cost (not done).
  10. smoltcp features: netd enables neither `socket-tcp-reno` nor `-cubic` (C), so
     there is no congestion control on the WAN path (correctness/fairness, not
     speed on this link).
  Suggested order: (1) stage counters, then 2 (checksum policy), 4/5 (copy and
  lock structure), 6 (loopback), 7 (relay batching), 8 only if counters show ring
  stalls, 3 only with a GSO-capable backend.
- netd stage-cycle measurement (2026-12-02, 1 vCPU, `stage-2..4`, single runs;
  historical TEMP-STAGE counters, since removed, plus a former 20 s sleep before
  `speedbench: complete` in the private probe). TSC 3.99 GHz.
  Download (per 4 MiB-like windows, 9.6k data frames + 4.8k ACKs, owner thread):
  one stack turn is ~104 us wall and ~7.5 poll_one; 68% of it (~70 us/turn, 8.7 us
  per data frame) is the FIRST `packet_relay().0.lock()` at the top of
  `run_readiness_turn` (stage `rlk1`); `poll_budget` is ~29 us/turn (28%) and
  thread CPU time per turn is ~32 us, matching it. So netd's real CPU is ~3.9 us
  per data frame; of that ingress 1.4 (refill syscall ~2.5 us/call at only ~2.7
  frames/call), two clock reads per `poll_one` (`smol_now` + sweep `elapsed`)
  ~1.1, TX flush 0.7 (1 ACK per flush call), egress 0.2. The other ~8.7 us per
  frame is the owner blocked on the handshake mutex shared with the
  `netd-packet-wait` relay thread (the relay thread is woken by the owner's
  acknowledgement and its work + two context switches run before the owner
  resumes; exact holder/interleaving not separated). Upload: owner is idle ~75% of
  the time in `recvw` (waiting for the client's 32 KiB sends), so the upload
  limit is on the client->netd request side, not in netd's turn.
  Status (2026-12-10 review): the relay-thread handshake and the per-`poll_one`
  clock reads are already gone in HEAD - there is no `netd-packet-wait` thread,
  DVM RX arrives as an endpoint event (`NET_RECV_EVENT_PENDING`) on the owner's
  receive, and `run_readiness_turn` samples the clock once per turn. Nobody
  re-measured throughput afterwards (a 16-vCPU kvm-smoke was running, so no bench
  was started). Still open from the list: ACKs flushed per `poll_one`, refill
  batching (~2.7 frames/call), and the upload-side client->netd request path.
- Not measured: 2 vCPU, `--host-cpu-pressure`, `verify-all --profile pr`;
  formal strings naming the old netd threads/`PACKET_POLLING_ONLY_CADENCE` not
  re-checked.
- `prepare_shared_alias` reports a quota refusal (`try_charge_root`) as `None`,
  which callers map to `InvalidFrameOwnership`/EFAULT instead of ENOMEM.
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

## KakaoTalk "click shows nothing" investigation (2026-12-08)

- **Window path works, but slowly.** With Wine `WINEDEBUG=+waylanddrv,+win,+winsrvd` (temporary env entry in `services/loaderd/src/pe_runtime.rs`, removed) a 4-vCPU `kakaotalk.desktop` run created the `KakaoTalk Update` dialog (`#32770`, 404x128) as an `xdg_toplevel` with shm buffers; `uiserver` reported `wayland_windows=2`. It appears about 27-30 s after launch. The main `EVA_Window_Dblclk` window is created without `WS_VISIBLE`, so only the updater dialog shows.
- **Where the 30 s goes** (temporary open/read trace in `nt_dispatch.rs`, removed): ~9.7k `NtCreateFile` opens by the app (skin images under `/apps/kakaotalk/skin/default/image/{2.0,3.0}` and `layout`, same file up to 9x; ~820 opens of `/usr/share/fonts/...noto`, 66 of the two CJK `.ttc`) and ~85k `NtReadFile` calls (4 B and 4 KiB), in two bursts, plus a ~12-20 s stretch with continuous `storaged` reads and few opens. Kernel timestamps in this log are bursty, so per-phase times are approximate. The file-level attribution from those samples is below.
- **16-vCPU `kvm-run` (user's run):** the main thread (pid 161) blocked from ~43 s on a vfsd reply (handle `0x100e1`) and hit the 30 s `ipc-service-reply-timeout`; `runtimed` hit a 5 s one at the same time. Cause not found; not reproduced at 4 vCPUs.
- Benign: `get_class_windows 0xc0010578`, `create_class 0xc0010582`, `/pipe/svcctl` + `/pipe/lrpc/lsasspirpc` + `/PhysicalDrive-1` open failures, `err:secur32/dnsapi/vulkan/wgl` init noise. Second launch (pid 168) fails `NtLockFile 0xc0000055` (single-instance lock) as expected.
- **Window visibility audit:** only the updater (`0x100BC`) received a Wayland toplevel role and a rendered buffer. Its progress control (`msctls_progress32`, `0x100BE`) and `Static` text (`0x100C0`) are shown as children, not separate surfaces. The two root `EVA_Window_Dblclk` windows (`0x1003C`, main `0x1004E`), timer (`_eva_Win32Timer_WinClass`, `0x100B4`), OLE/clipboard message windows, and default/Wine IME helpers were not shown. The worker thread also created a hidden zero-size `0x100B6` (class lost in the log) and its own `Default IME` (`0x100BA`). Child EVA panes, list controls, edit controls, scroll controls, and tooltips under the hidden main window did not become desktop windows. The verbose trace drops some records in bursts, so this does not establish a complete child-HWND census.
- **Re-attribution:** joining the sampled `TDBG rw` records to opens by `(pid, fd)` places 577 consecutive 1-in-64 samples (~36.9k four-byte reads) on `/apps/kakaotalk/full_version.info`, before the main skin burst. A following 4 KiB stream includes the app's PE/DLL files. The traced data does not support attributing the long stretch to CJK fonts alone.
- **Optimization:** `vfsd` can now supply proof-bound clean pages from read-only FAT and read ahead within 32 KiB aligned windows on small, nonzero-offset cursor reads. Explicit small `pread`, mutable/non-FAT files, and watched reads do not use the new read-ahead policy. The existing cache validates the live storage/service proof; a failed speculative read retries the exact demand. See `docs/ai/performance/file-read-path.md`.
- **Performance:** paired 4-vCPU read-only DVM-shmem runs (uninstrumented signed images, 2 GiB, `--launch-desktop kakaotalk.desktop --hold-seconds 50`) logged 151,552 storaged reads in both controls versus 94,208 in both candidates before the second mapped window. That is about 38% less aggregate read work. Launch-to-window was 32.132/29.105 s before versus 30.046/30.073 s after, so a window latency gain is not established. Logs: `logs/kakao-read/{control,candidate}-{1,2}.debugcon`.
- **Remaining startup work:** a third candidate boot (`phase-4`) measured 29.471 s to the window. Its last periodic `storaged` sample was at +25.586 s; the early high-rate reads subsided by +6.2 s, but the lower-rate reads continued alongside the skin/layout phase. `NtCreateFile` was also making a redundant `FSTAT` IPC after each remote open solely for the file type. The follow-up uses the type already bound by `OPENAT` and copies the resolved path only for directories. With both changes, two matching boots (`open-{1,2}`) reached the compositor marker at 28.881/28.889 s and both logged 94,208 storaged reads. The interval after the early burst still needs per-operation attribution.
- **Validation:** `cargo xtask check`, signed `cargo xtask build`, and host unit tests for kernel-compat, rustos-user-abi, vfsd, and storage-fat passed for the read-ahead batch. The 4-vCPU controls and candidates passed KVM smoke; after the open change, workspace check, the signed build, kernel-compat's 658 tests, and `ntprobe: PASS (0x30 checks)` (including directory opens) passed again. The PR formal profile was not re-sealed. Some 4-vCPU boot logs on both sides have pre-launch reply-timeout diagnostics (for example control-2 pid 95 at 0.60 s and open-2 pid 71 at 0.39 s); these were not KakaoTalk's 30 s timeout. A 16-vCPU automatic launch reached the updater dialogue's child controls and passed the 50 s smoke hold without the earlier reply timeout, but the slow-present window-count marker was absent; actual visibility was not independently verified and the earlier timeout remains unexplained.
- **Startup follow-up (in progress):** temporary main-thread syscall aggregation (`logs/kakao-read/nt-phase-1.milestone-wall`) at a 29.1 s 4-vCPU launch attributed 8.7 s to `NtCreateFile`, 5.1 s to `NtReadFile`, 4.6 s to `NtMapViewOfSection`, 1.7 s to `NtQueryVolumeInformationFile`, 1.4 s to `NtQueryAttributesFile`, 1.0 s to `NtClose`, and a separate 2.0 s wait. The baseline diagnostic saw the updater, but its smoke did not pass: concurrent DVM block/GPU output split the probe's required GPU ready record. With read-only FAT physical caching and decoded directory slots, local Win32 disk type queries, and existing bulk reads for Win32 sections, `io-phase-1` passed KVM and reached the updater in 22.933 s with 19,456 storaged reads. `NtMapViewOfSection` fell to 2.48 s and volume-device queries to ~5 ms, but `NtCreateFile` still took 7.9 s.
- **Allocation follow-up:** `vfs-attr-1` (passed, 23.733 s with diagnostic logging) put the rising open latency in vfsd's metadata turn (median ~40 µs early, ~598 µs in the middle), not Win32 path preparation (~3 µs). The old shared service allocator linearly searched and reinserted into its address-ordered list on every allocation/free. Replaced that list with an in-band AVL index with a subtree maximum, exact neighbour coalescing, and no change to the futex/growth boundary. Temporary guest diagnostics removed. Synthetic fragmented churn fell from ~349–361 ms to ~4.0–4.6 ms; that test measures heap work, not application startup. Host runtime (75), storage-fat (59), vfsd (291) and kernel-compat (658) suites, workspace check, signed build, 11 impacted native contract witnesses and static source conformance passed. `run-source-conformance.sh` now honors `--static-only` instead of silently running the full witness set. Same-image guest NT regression probe passed `0x32` checks, including the new file type assertions. The PR formal profile was not re-sealed.
- **Independent pixels:** `avl-pixels-4`, `avl-confirm-4` and `avl-pixels-16` showed the updater in about 10–11 s after automatic launch. `avl-click-gtk-16b` drove the desktop icon via the DVM tablet socket and showed the updater about 11–12 s after click, with no `ipc-service-reply-timeout` in that run. The host harness temporarily used the GTK backend to make the tablet available; the signed guest image was unchanged and the host override was removed. All four passed the 50 s hold. See `docs/ai/performance/file-read-path.md` for scanout intervals and `logs/kakao-read/` for the captures. The screen shows the updater, not the main/login window. `netd` logged `DVM network transport unavailable` when KakaoTalk tried to create a TCP socket; these offline runs do not establish whether a connected update/login reaches the main window.
- **Unresolved tail:** `avl-1` reached the compositor's advisory marker at +10.341 s; `avl-2` took +20.236 s just to create updater controls. The latter passed smoke; its old wrapper exited 1 for a missing slow-present timing line, not a guest failure. Both slow bulk IPC calls spent 5 s in the queued send/handoff/wait path. Scheduler snapshots for the vfsd→storaged leg (`0x1000a`) report requests taken and response present while the exact caller waited for the reply, so track wake/dispatch separately from storage service time. The nested KakaoTalk→vfsd waits (`0x10004`) were still pending. No scheduler change was in this image. The speculative early clean-cache bind on read-only reopen was removed; it was not in these images.
- **Static optimization pass (8 independent GPT-6.1 Terra xhigh reviews):** NT read/write now uses the admitted buffer/length snapshot, and NT open decodes the name once for both device and filesystem routing. vfsd metadata borrows the relative path and volume, avoiding creation of a parent cache key and extra references. Positioned kernel bulk reads stage straight from validated memfd chunks (user reads keep bounded bounce/copyout). The pass also keeps an unchanged paired wait epoch across queue-custody return, consumes queued handoff replies through the normal deadline/retirement path, checks proof-bound FAT range reads even on cache bypass, and scans ambiguous directory keys instead of returning another slot. Added focused regressions for retry identity, short bulk payloads, and FAT proof/alias behavior. Static inspection does not attribute either `avl-2` stall to the paired race. The ~2 s NT wait still lacks a correlated handle/timeout/presentation trace. No build, tests, or KVM run for this batch; next validation is a coherent signed build, focused host tests and the same 4/16-vCPU pixel workload. Keep inline VFS reply retention and compact STATX framing separate until there is post-AVL phase evidence and a wire/lifetime design.

## App GPU acceleration platform: first layer (2026-12-11)

Design: `chrome-gpu-acceleration-design.md` (revision 3, real-hardware basis,
`shared` tier default recommended, not yet user-confirmed for DVM kernel/RAM).

- Done, host-tested: `driver-domain-protocol::gpu_context` (128-byte canonical
  control records; 42 crate tests) and `libs/gpu-policy` (policy state machine;
  18 tests incl. randomized invariant mix). `cargo xtask check`,
  `formal-contracts check` and doc-layout/context checks pass; clippy clean for
  the new code (one pre-existing `type_complexity` warning in
  `abi_registry_tests.rs`).
- Disconnected / not done: `gpud` service, multi-slot DVM ring + VMM config,
  kernel render-node/ioctl/sync_file/blob mapping, DVM worker + image
  (virglrenderer, Vulkan driver, possible kernel bump), uiserver dmabuf v4 +
  explicit sync, DeviceBuffer write-fence, Wine Vulkan + ELF library loading,
  Mesa/runtime staging, loaderd GPU Job class, formal models, all S0 spikes.
- Do not enable `shared` by default on the physical lane before the S0
  hang-injection result (resetless lab lane).

### S0 results (2026-12-11, same task)

- Native-context winsys needs 64 rings and HOST3D mappable blobs; our aperture
  model requires DVM-allocated, aperture-backed blobs imported via the dma-buf
  exporter (renderer blob path must be patched). Do not bump the DVM kernel on
  current evidence; raise the physical DVM profile to 4 GiB.
- Chrome + `--use-angle=swiftshader` (KVM smoke, manifest restored
  byte-identical afterwards): GPU process dead-on-arrival (exit_code=4) with a
  user fault + `Stale` VMA at 0xc408600000 in pid 194 tid 202. Not root-caused;
  evidence in `build/kvm/rustos-debugcon.log` of that run (overwritten by the
  next KVM run). Fix before hardware GPU work.
- Hang injection (S0b) not run; needs the user at the physical machine.
- `DVM_GPU_CTX_MAX_RINGS` raised 8 -> 64 (found by reading Mesa); tests pass.

## 2026-12-13 cleanup

- Removed `docs/ai/token-policy.md` and AI read/context tuning wording from `AGENTS.md`, `docs/ai/*`, skills; dropped size-budget and preload guards from `tools/agent/check-ai-context-contract.sh` (hook wiring, MCP surface and doc-layout checks stay).
- Unreferenced docs kept on purpose (live work, not dead): `docs/ai/ibt-hardening.md`, `docs/ai/kernel-ibt.md`, `docs/ai/performance/core-paths.md`, `docs/ai/performance/network-turn-plan.md`, `docs/validation/ring3-provider-custody-acceptance.md`.
- Hook loosening (`.claude/hooks/pre_bash_destructive.sh` generated-path rules, `pre_read_large_file.sh`) is for the user to apply; patch script is in the session scratchpad.
- pool_lease: added a seeded random-operation model test (claimed bitmap == live lease pages, mapping counts == live holds, quiescent => no stale lease, stale holders fully reported); removed the unread `RECLAIM_EPOCH`. loom/shuttle gpu_pool proofs pass and kill 3 hand mutants (fetch_sub Relaxed, reclaim ignores count, barrier ignores stale). No new herd7 litmus: the quiescent word is a Release store / Acquire load pair and `tlb_ack_reclaim_publication`/`gpu_revoke_reset` litmus already cover the neighbouring orders. Not run: multi-vCPU boot of forced revoke.
- S6 boot (1 vCPU, sim DVM image in `driver-domains/linux/out-sim`, `RUSTOS_DVM_OUT=out-sim cargo xtask kvm-smoke --rustos-vcpus 1 --gpu-pool-probe`): P1-P7 ok after two fixes: RustOS `gem_close` reserved response space for the write-only GEM_CLOSE so the worker refused every close with EINVAL (BOs only died with the fd); probe P4 zero check was inverted. Open: 4-vCPU forced-revoke run, formal pr gate, RustOS has no `alarm` (syscall 37) so probe child timeouts rely on the parent.
- alarm(2) implemented (ring0 `kernel/ps/src/user/alarm.rs`, housekeeping-serviced SIGALRM; `setitimer`/`getitimer` still absent); `kvm-smoke --local-fd-probe` passes 228 checks incl. alarm. 4-vCPU `--gpu-pool-probe` passed 4 of 5 boots with P1-P7 ok every time; the one failure was uiserver being refused `application-thread-budget` (default 983-thread grants shared by all session programs) for the whole boot, a launch-order race in loaderd admission, not the pool path.

## 2026-12-13 formal gate status (end of session)

- `formal/selftest.sh` passes entirely. The kernel policy-boundary failure (compat classified
  `/dev` by path) was fixed by making routing data: `TMP_MOUNTS` and `VFSD_ROOTS` in
  `kernel_vfs/mod.rs`, `VirtualDevKind::NODES` in `virtual_fs.rs`, one generic `below_root`.
  Kernel mounts/nodes are claimed first; everything else under a vfsd root is remote. Behaviour
  is unchanged (tests `routing_tests`, kernel-compat 688 pass, 1-vCPU `--local-fd-probe` boot
  passes). The kernel still names `/dev` as a vfsd root; moving that ownership out of ring0
  entirely would need the kernel's virtual nodes to be registered by vfsd.
  `formal/verify-all.sh --profile pr` was started after this; see its result in the report.
- Fixed in this batch: `dvm-gpu-rpc` zero-trust row + `dvm-gpu-rpc-ingress` flow
  (6 transitions, bound to `DvmTransportLifecycle` witnesses; the model does not yet
  cover GPU RPC's full restart lifecycle), module contracts + debt rows for
  `phys/cache_custody.rs` and `runqueue/remote_mailbox.rs`, stale SMP token sequences
  for the typed-wake protocol move (`wait/protocol.rs`, `wake_publication.rs`),
  `help.rs` binding-exempt mention.
- Warning left: `dvm_display/app_buffer.rs` undocumented ordering debt grew 10 -> 13
  (13 Acquire loads need `// ORDERING:` comments, ledger row says 10).
- Not started: generic device-file proxy replacing `amdgpu_render.rs` (needs a DVM
  worker `mmap`-and-report-extents op plus a layout-descriptor table for nested ioctls;
  cannot be validated without real amdgpu hardware, so it was not reshaped blind).

## Chrome/YouTube scanout corruption triage (2026-12-14, unresolved)

- User screenshot: YouTube watch page with a large blue/black diagonal polygon over the player area and one right-column tile showing sheared glyph debris instead of a thumbnail and title.
- The live `dvm-gpu-screendump.sock` dump shows the same corruption, so the bad pixels are in the guest scanout (Chrome buffer or uiserver composition), not the host viewer.
- Live debugcon, `rustos-vmm.stderr.log` and DVM serial showed no GPU error; fences completed (`health completion_us` 0.4-2.8 ms) and relay frames ran with `zero-copy=0` (staged-copy).
- No cause confirmed. Prime suspect to check first: `kernel/compat/src/user/sysops/virtgpu_render.rs` shadow-BO sync. `execbuffer` pushes the whole shadow before submit and pulls it back after the fence (`sync_shadow`). A pull can overwrite bytes another thread wrote into the same BO and not yet submitted (lost update), which would explain both garbled texture tiles and bad vertex data. Not reproduced.
- The mmio/interval, pager_vma and app_buffer edits from this session were reviewed as moves or comments and are unlikely causes; not bisected.

### Pi continuation: two shadow regressions isolated

- **Before:** In `build/virtgpu-corruption/before-wait.log`, normal `WAIT`
  overwrote two unsubmitted bytes (one per transport chunk). The second
  baseline (`before-shadow-quota-debugcon.log`) passed the WAIT control but
  failed `MAP` with `ENOMEM` at zero-based index 64, using only 4 KiB per BO.
  The old IPC backing also required physically contiguous pages. CPU snapshots
  from those intentional failures are partial (no guest monitor socket), not
  evidence about the graphics defects.
- **Fix:** WAIT is completion-only, and EXECBUFFER publishes only fenced
  provider changes compared with the exact staged bytes. Fixed-size private
  memfd shadows use noncontiguous, Job-charged pages while retaining the render
  grant. A mapped BO survives GEM close and cannot be reopened by its stale
  render token. The offline Chrome lane additionally checks occlusion results
  to guard against losing mapped query writeback when WAIT stops copying.
- **Evidence:** `cargo xtask check`; host tests (691 compat, 1,352 PS, 497
  xtask; two pre-existing ignored); 25 static-cost boundaries, performance
  source contracts and `formal-contracts check` passed. Final 1- and 16-vCPU
  offline Chrome runs both exited 0 after all 13 virtgpu cases, eight alternating
  occlusion queries, eight fenced pixel readbacks, a 20 s hold and the independent
  PRIME scanout check. Runtime logs and PPMs are under
  `build/virtgpu-corruption/`. The 16-vCPU run is not PR-sealed evidence.
- **Separate startup failure:** `kvm-1vcpu-dvm.log` reaches relay RR admission,
  then `SIGXCPU RLIMIT_RTTIME` without a first presented frame. The guest UI
  times out before Chrome can paint, even though the virtgpu probe passes.
  `kvm-query-diag-dvm.log` demonstrates the same soft warning before a first
  staged-copy frame that does finish (59.730 ms frame vs 5.086 ms render).
  The checkpoint for a DVM follow-up is the cold first frame: keep the hard
  guard, run cold staging under normal scheduling, and require the existing
  RT admission before publishing live readiness. The DVM build planner reports
  an unsafe cached config transition; a DVM change needs a signed full rebuild
  and separate cold/load qualification. No DVM scheduling policy was changed.
- **Unverified:** The live streamed YouTube symptom has not been replayed.
  The two isolated regressions can corrupt or starve rendering; the original
  screenshot alone does not establish which path produced it. No physical GPU,
  full PR gate, or long-duration video result.

## C:/D: are never written by xtask; external apps on C: (2026-12-15)

- Decided with the user: `build`, `kvm-run` and `kvm-smoke` only touch the system
  partition (P0). C:/D: hold only what a person puts there by hand; no `install-c`
  command and no `data/` staging folder exist (an earlier automatic C: installer
  was written and removed; its diff is not kept in the repository).
- Done: `libs/runtime-control/src/external_apps.rs` scans `/data/apps/<name>/app.tsv`
  (registry line format) and admits only manual, unprivileged launches of a program
  inside its own folder; signed entries win id/package clashes. runtimed resolves an
  unknown program id through it (`catalog::resolve_external_program`), uiserver's
  launcher merges it and re-polls with backoff for a late C: mount. xtask: the Chrome
  probes (`--chrome-gpu-launch-probe`, `--chrome-4k-probe`) require `--os-disk` and
  expect `exec=/data/apps/chrome/chrome`; `--launch-desktop` accepts an id missing
  from the staged registry when `--os-disk` is given. Unit tests: runtime-control,
  xtask (506 pass).
- Disconnected: Chrome/KakaoTalk are still staged into P0 (`/apps/...`) by the local
  `RUSTOS.package.toml`; the C: layout has never been booted. Chrome's closure outside
  the bundle is 107 libs / 111 MiB plus NSS dlopen modules, Qt Wayland plugins, XKB
  data, Noto fonts, glibc locales and gconv (`stage/runtime_libs.rs` stages them only
  when `/apps/chrome/chrome` is staged); a self-contained C: folder needs them all
  plus env overrides (LD_LIBRARY_PATH, LOCPATH, GCONV_PATH, XKB_CONFIG_ROOT, fontconfig).
  Once proven, delete the Chrome branches of `stage_prebuilt_app_runtime_libraries`.
- Unverified: no KVM boot ran after these edits; the `--chrome-gpu-launch-probe`
  failure (`virtgpu ... errno=5`, hang before kernel output) seen before this work was
  never attributed. Chrome on mutable C: also loses the immutable-volume exec/pager
  fast paths (unmeasured).
- To write a file onto C: from the host there is no mtools/root here; a loop mount
  with root, or `fatfs` code outside the repository, is needed.
- **2026-12-15 completion (`/partitions/C`, `/partitions/D`, Chrome/KakaoTalk on C:, optimization):**
  - Migrated partition/drive mounts from `/data`/`/drives/...` to colon-free `/partitions/C`, `/partitions/D`.. (preserving Windows `C:\`/`D:\` translation; avoiding `:` splitting in POSIX `LD_LIBRARY_PATH`/`QT_PLUGIN_PATH`/`PATH`). Fixed `virtual_fs.rs::with_root_dir_entries` (`"partitions"` missing) and `state_checkpoint.rs::is_volatile_mount_path` (only exact `/partitions` volatile), `launch_profile.rs` `is_volatile_tmpfs(statfs)`, `stage/runtime_libs.rs` (OS P0 always stages XKB/Noto/locale/gconv when a prebuilt app like `mesavirgl` is staged), `kvm_chrome_gpu_profile.rs` (`QT_PLUGIN_PATH`, `LD_LIBRARY_PATH`), and `apps/{chrome,kakaotalk}/{README.md,app.tsv.example}`.
  - Enabled generation-guarded mutable-volume `State::Demand` paging (`VFS_FILE_IDENTITY_FLAG_DEMAND_MAP`), clean mutable `file_bytes_cache` + `ReadAheadWindow`, and larger `storage-fat` `dir_cache`/`dir_index`/`READ_WINDOW_COUNT`.
  - Measured 8-vCPU KVM (`build/test-disks/os-apps.img`): Chrome `--chrome-gpu-launch-probe` launch->WebGL pass `3.956 s -> 2.891 s` (`storaged` reads `26,624 -> 20,480`, stalls `3.687 s -> 1.925 s`, `pager-file` `9.52 MB -> 46.02 MB`); KakaoTalk `kakaotalk.desktop` launch->first frame `9.124 s -> 8.144 s` (`storaged` reads `35,840 -> 7,168`, `pager-file` `37.57 MB -> 66.77 MB`).
  - Verified C:/D: persistence (`--chrome-compat-probe` `first` & `second`), `nt-probe.desktop` with `--os-disk` + `--disk`, and 1-vCPU `kvm-smoke` on the final build (`~/.local/share/rustos-disks/os.img` untouched; test images remain in `build/test-disks/`).
- **2026-12-15 completion (Android-style P0 vs `C:` separation & default disk-backed `kvm-smoke`):**
  - Added `InstallPartition::{System, Data}` (`partition = "data"` in `[install]`) and `Config::data_image_dir` (`build/data-image`). Moved all 24 non-system Ring 3 app/probe packages (`shell`, `wayclick`, `bc`, `diskbench`, `dlbench`, `execsmoke`, `waitprobe`, `windows/*`, `abifuzz`, `chromeprobe`, `faultprobe`, `gpupoolprobe`, `ipcbench`, `libmapprobe`, `localfdprobe`, `netprobe`, `oomhog`, `procstress`, `virtgpuprobe`) out of P0 (`build/image/apps`) into `build/data-image/apps` and updated staged desktop/startup/launch registries and runtime path checks (`kernel/compat/src/user/syscall/linux/debug_ops.rs::first_frame_source`, `services/loaderd/src/application_jobs.rs` + `formal/implementation-mutations.tsv` lines 69-70, `services/vfsd/src/state_storage.rs`, `services/runtimed/src/image_probe.rs`, `apps/{execsmoke,localfdprobe,ipcbench}`, `tools/xtask/src/{bench,native_abi,stage}`). Only `apps/mesavirgl` (vendor GPU `.so` bundle) and `apps/smpqual` (formally pinned in `early-system.img` / `SmpRing3Qualification.tla`) remain in P0 `apps/`.
  - Updated `kvm-smoke` (`tools/xtask/src/kvm/smoke_args.rs`, `layout.rs`, `disk_image.rs`) to attach a disk with writable `C:` populated from `build/data-image` by default (except `--kernel-stack-guard-fault-probe`, `--smp-ring3-qualification`, `--recovery-probe`, `--storage-dvm-expect-flush-fault` read-only/isolation proofs), and added `disk_image::sync_c_drive_dir` to sync staged `build/data-image` files onto ephemeral or `--os-disk` `C:` partitions without touching user data or external apps (`chrome`, `kakaotalk`).
  - Added 1-time diagnostic rejection logging in `services/uiserver/src/app/bootstrap.rs` for `/partitions/C/apps/*/app.tsv` scans and installed Chrome/KakaoTalk onto `~/.local/share/rustos-disks/os.img` P1.
  - Verified under KVM: bare `kvm-smoke --timeout 60`, `--gui-dvm-surfaces --hold-seconds 3`, `--chrome-compat-probe`, `--launch-desktop nt-probe.desktop`, `--launch-desktop execsmoke-1.desktop`, `--oom-hog`, `--local-fd-probe`, `--rustos-vcpus 8 --chrome-gpu-launch-probe --os-disk ~/.local/share/rustos-disks/os.img`, and `--os-disk ... --disk ~/.local/share/rustos-disks/d.img --launch-desktop kakaotalk.desktop`. Full `formal/verify-all.sh --profile pr` seal and `--recovery-probe` / `--smp-ring3-qualification` KVM re-runs remain unexecuted.
