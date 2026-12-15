# AI Commands

Run from repo root.

## Build, stage, check

| Command | Use | Writes | Common failure meaning |
| --- | --- | --- | --- |
| `cargo xtask verify` | run check, build, `cargo test --workspace --features rootd/host-test,procd/host-test`, then the `pr` formal seal (which includes `formal/selftest.sh`, not a separate stage). Stop at the first failure; print one success line per stage with `elapsed_seconds`. All stage logs, including successful check/build logs, remain at `build/verify/<stage>.log`; failures print the exact rerun command, first useful diagnostic, and at most 120 trailing lines | `target/`, `build/`, `build/formal/`, `build/verify/` | whichever stage failed, named in its bounded output |
| `cargo xtask verify --gate [--repeat N] [--rustos-vcpus N] [--min-ui-fps N]` | the same pipeline and then the acceptance boot lane, defaulting to 4 boots at 8 vCPUs with a 60 fps floor. The seal is always the stage immediately before the boots, because a seal binds the source tree and any edit after it invalidates it | as above plus `build/kvm/` | as above, plus the per-run boot failures `kvm-smoke` names |
| `cargo xtask dev-plan` | classify tracked and untracked changes into fast `now` checks and one-time `stable-batch` gates; suggested KVM dry-runs use `--no-build` to validate existing inputs without an implicit image rebuild | none | non-UTF-8 path or unavailable Git worktree |
| `cargo xtask cost-check [--report <new.json>]` | check [reviewed OS hot-path source costs](performance/static-cost.md); no guest or timing measurement | optional inventory and diagnostics JSON | missing anchor, increase in reviewed cost, or new opaque operation |
| `cargo xtask formal-contracts test [PATH ...]` | run impacted native witnesses once per exact package/feature selection; each requested pass line and the executed count are mandatory; no paths means current worktree impact | `target/` | missing, ignored, failed or excess witnesses, unmapped high-risk source, or compiler failure |
| `cargo xtask check` | validate layering/manifests/workspace | `target/` | dependency layer violation, bad manifest, missing target |
| `cargo xtask check --timings` | run the same check and print deterministic phase timings | `target/` | same as `check`; the slow phase identifies the next optimization target |
| `cargo xtask build` | full OS build + stage | `target/`, `build/` | compile error, missing firmware/artifact, manifest staging error |
| `cargo xtask build --timings` | run the same build and print phase timings | `target/`, `build/` | same as `build`; the slow phase identifies the next optimization target |
| `cargo xtask build-user` | userspace packages only | `target/`, `build/artifacts` | service/app compile error |
| `cargo xtask stage` | restage built artifacts into P0 (`build/image`) and `C:` (`build/data-image`) | `build/image`, `build/data-image` | missing required artifact, bad install path |
| `cargo xtask clean [--stale DAYS] [--scratch] [--dry-run]` | reclaim aged compilation residue or regenerable formal scratch; bare `clean` is the full wipe, not routine build recovery | selected generated artifacts; bare form removes `target/`, `build/`, `logs/`; `--dry-run` deletes nothing | invalid age or cleanup I/O failure |

## Run and debug

| Command | Use | Writes | Common failure meaning |
| --- | --- | --- | --- |
| `cargo xtask build-dvm` | build the pinned Linux DVM, cryptographically verify every installed module against its generated X.509 certificate, and emit a self-contained schema-9 bundle | `driver-domains/linux/out/` | missing Buildroot prerequisite, unsigned/foreign module, or source/artifact mismatch |
| `make -C driver-domains/linux build-plan` | read-only classification of the next DVM build as cold/full or explicit incremental lanes | temporary config probe only | stale Buildroot/toolchain identity, unsafe config transition, or the listed kernel/package/rootfs lanes |
| `make -C driver-domains/linux selftest-config-cache` | prove the config admission policy and that a kernel-fragment mutation changes the kernel lane without changing the host-toolchain lane | temporary files only | cache boundary regression |
| `make -C driver-domains/linux ccache-stats` | report Buildroot's persistent compiler-cache hits and misses | none after the cached ccache tool exists | missing/incomplete Buildroot host tools |
| `make -C driver-domains/linux profile-build` | generate Buildroot's package/step duration graphs after a completed build | `out/buildroot-output/graphs/` | incomplete timing data or missing matplotlib/numpy |
| `cargo xtask verify-dvm` | verify every co-located DVM artifact, kernel signature-enforcement configuration, certificate, source lock, and control contract | none | altered/missing DVM artifact, signing policy, source input, or contract |
| `make -C driver-domains/linux verify` | recheck Buildroot/kernel configuration and every installed module's detached PKCS#7 signature without rebuilding the DVM | temporary files under `/tmp` only | unsigned, malformed, or foreign-signed module; stale build tree |
| `make -C driver-domains/linux stage-release DEST=/trusted/new/path` | verify, copy, reverify, and atomically publish the eight-file DVM bundle to a fresh owner-controlled path | the new destination only | existing destination, symlink/mutable ancestor, or artifact mutation |
| `make -C driver-domains/linux rebuild-agent` | rebuild only the DVM control/input agent while preserving the Buildroot host toolchain | DVM package/artifacts only | agent compile or artifact refresh failure |
| `make -C driver-domains/linux rebuild-display` | rebuild only the DVM display relay while preserving the Buildroot host toolchain | DVM package/artifacts only | display relay compile or artifact refresh failure |
| `make -C driver-domains/linux rebuild-net` | rebuild only the DVM network relay while preserving the Buildroot host toolchain | DVM package/artifacts only | network relay compile or artifact refresh failure |
| `make -C driver-domains/linux dev-agent` | compile only the cached DVM control/input package; no rootfs or artifact is created | `out/buildroot-output/target/` only | cold/stale configuration; run `build` first |
| `make -C driver-domains/linux dev-display` | compile only the cached DVM display package; no rootfs or artifact is created | `out/buildroot-output/target/` only | cold/stale configuration; run `build` first |
| `make -C driver-domains/linux dev-net` | compile only the cached DVM network package; no rootfs or artifact is created | `out/buildroot-output/target/` only | cold/stale configuration; run `build` first |
| `cargo xtask kvm-smoke` | concurrently boot Linux DVM and RustOS with QEMU/KVM at the default 16 vCPUs (`--rustos-vcpus 1` for a uniprocessor boot). Without `--gui-dvm-surfaces` the RustOS guest has no display provider, so uiserver's required display dependency gives up 30 s after it starts: the plain command can only pass if every marker arrives inside that window, and a longer run fails with `dependency=display errno=11 ... (no --gui-dvm-surfaces)`. Use `--gui-dvm-surfaces` (implied by `--hold-seconds`, `--launch-desktop` and the session probes) for any run that must outlive it | `build/kvm/` | unavailable `/dev/kvm`, guest exit, missing readiness marker |
| `cargo xtask kvm-smoke --hold-seconds <1..=180>` | observe mode: after the normal readiness acceptance keep both guests up for that many seconds, on top of the `--timeout` readiness budget (total wall bound is `timeout + hold`), then pass only if no guest exited, no startup/stall/crash/display-relay failure appeared, and every accepted marker still holds. Implies `--gui-dvm-surfaces` (the required display dependency gives up 30 s after uiserver starts, so a longer hold needs a display provider). Refused with `--storage-dvm-only`, `--recovery-probe`, `--min-ui-fps`, `--smp-iteration`. Replaces the `--expect <never-matching>` workaround | `build/kvm/` | `hold failed N s into the window: <cause>`, guest exit, a marker that disappeared |
| `cargo xtask kvm-smoke --launch-desktop <id>.desktop` | KVM-only: writes the private `kvm-launch-desktop-v1.env` contract (`contract=rustos-kvm-launch-desktop-v1`, `desktop_id=<id>`) on the per-run disk; runtimed launches that catalog program once the UI is ready through its tracked-launch path and logs `runtimed: kvm launch-desktop launched desktop_id=<id>`, which the run requires. Implies `--gui-dvm-surfaces`. The id must match `[A-Za-z0-9_-]+.desktop` (no separators), exist in the staged `usr/share/applications` (checked before boot) and in runtimed's loaded catalog as a non-service program; otherwise `runtimed: kvm launch-desktop FAIL ...` ends the run. Without the file runtimed does nothing; product images never carry it. Refused with `--storage-dvm-only` and `--smp-iteration` | `build/kvm/` | `kvm launch-desktop FAIL desktop_id=.. reason=.. errno=..`, missing `launched` marker |
| `cargo xtask kvm-smoke --rustos-vcpus <1\|8> --launch-desktop waitprobe.desktop --expect 'waitprobe: done' --timeout 180` (and `win-latency-probe.desktop` / `'winlat: done'`) | wait/wake latency measurement (observation, not a speed gate): timer/timeout overshoot, thread and process blocking round trips, signal delivery (`apps/waitprobe`), and the Win32 counterparts plus thread/process creation and small file I/O (`apps/windows/win-latency-probe`). One `waitprobe:`/`winlat: case=<name> n= p50_ns= p90_ns= p99_ns= max_ns= mean_ns=` line per case, a 30 s per-case watchdog (`FAIL stage=watchdog`), host comparison recipe and results in `docs/ai/performance/wait-latency.md` | `build/kvm/rustos-debugcon.log` | `case=... FAIL stage=...`, `done cases=N failed=M` with M>0, missing `done` |
| `cargo xtask kvm-smoke --host-cpu-pressure <1..=100>` | loaded-host timing profile for readiness claims: keeps that percent (rounded up to whole cores) of the host cores the run may use busy, one pinned worker per core, for every `--repeat` boot; prints `timing profile host-cpu-pressure=...`. Refused with `--smp-iteration` (sealed evidence does not record the profile); no effect on `--dry-run` | `build/kvm/` | pin/affinity failure before launch; otherwise the smoke's own failures |
| `cargo xtask kvm-smoke --library-map-probe --gui-dvm-surfaces --dvm-block-shmem` | opt-in library-cache proof: writes the private `libmapprobe-v1.env` contract and requires the `library-map-probe:` marker lines (mapped, shared frames, cow-isolated, eof-zero, fork-semantics) and one `shared frames=N cow-isolated eof-zero exit-clean` completion | `build/kvm/` | `library-map-probe: FAIL <reason>` or missing marker |
| `cargo xtask kvm-smoke --local-fd-probe` | opt-in pipe/pipe2/eventfd/eventfd2 proof (implies `--gui-dvm-surfaces`): writes the private `localfdprobe-v1.env` contract so the `apps/localfdprobe` session program runs EOF, EPIPE/SIGPIPE, atomic/partial write, blocking wakeup, dup/fork/exec and poll/epoll cases. Requires `localfd: <case> ok` for all ten cases and `localfd: PASS`; fails fast on `localfd: FAIL`; see [local-fd validation](abi/local-fd.md#validation). Passed on 1 vCPU at `615b115c` | `build/kvm/` | `localfd: FAIL <case>`, missing `localfd: ... ok` marker |
| `cargo xtask kvm-smoke --chrome-compat-probe [--os-disk <path>]` | opt-in Chromium-class Linux surface proof (implies `--gui-dvm-surfaces` and `--writable-storage`): writes the private `chromeprobe-v1.env` contract so the `apps/chromeprobe` session program runs tmpfs (/tmp, /dev/shm, /run/user/1000), `/partitions/C`, lock, AF_UNIX/netlink socket, memory-syscall, `/proc/self` (`proc.*`) and fd-identity cases. Requires `chromeprobe: <case> ok` for every case plus `chromeprobe: PASS`; per-case failures print `chromeprobe: <case> FAIL <detail>`, the aggregate `chromeprobe: FAIL` ends the boot. With `--os-disk <path>` (also accepted by `kvm-smoke` and `kvm-run`; see the disk row below) select `--chrome-probe-persist first` on a fresh disk, then `--chrome-probe-persist second` on the same path; the latter must verify the existing marker bytes. Persistence passed in the recorded two-boot runs; see [dated compatibility results](chrome-gap-fs-net.md#acceptance-not-yet-complete) for other cases | `build/kvm/` | `chromeprobe: FAIL`, `chromeprobe: <case> FAIL`, missing `chromeprobe: ... ok` marker |
| `cargo xtask kvm-smoke --os-disk <path> [--disk <path> ...]` (also `kvm-run`) | disk layout: xtask always attaches a small ESP disk (GPT, FAT32, only `EFI/BOOT/BOOTX64.EFI`, never lettered) and boots the RustOS VM from the read-only `build/rustos-system.img` kernel/system artifact; the storage DVM serves the OS disk. The OS disk layout is GPT with P0 `RUSTOSSYSTEM` (4 GiB FAT32, hidden/read-only, POSIX `/`, rewritten from `build/image` every run: kernel, Ring 3 services, `.so` libraries, `apps/mesavirgl`, Wine DLLs, fonts/locales/XKB, assets, registries, and `apps/smpqual`) and P1 `RUSTOSC` (4 GiB FAT32, `C:`, `/partitions/C`, holding all moved Ring 3 apps and probes synced from `build/data-image` alongside user files and user-installed apps). With `--os-disk <path>` (implies `--writable-storage` and `--dvm-block-shmem`), a missing file is created and an existing one has P0 refreshed in place plus staged `C:` apps synced without touching user data or external apps (`chrome`, `kakaotalk`). Bare `kvm-smoke` without `--os-disk` also attaches a writable per-run OS disk populated from `build/data-image` (except `--smp-ring3-qualification`, `--recovery-probe`, and `--storage-dvm-expect-flush-fault`, which use read-only DVM block transport). `--disk <path>` (repeatable, at most seven) attaches further whole disks in attach order: a missing file is created as a sparse 1 GiB GPT disk with one FAT32 partition (random GUIDs); every partition gets a persistent letter (`/partitions/D`.. by default, remembered by partition GUID in `C:\.rustos\drive-letters`; a FAT disk without GPT is keyed by its volume serial). The harness signs one disk record per file into the block aperture. The same file may not be attached twice; `--data-disk` / `--extra-disk` no longer exist | OS disk and extra disk files; `build/kvm/` | repeated or unreadable disk, more than seven, a path with a comma, geometry that is not a whole number of 4096-byte blocks, an OS disk that is not this layout (recreate old `c.img`), or a live header whose extra-disk count differs from the run |
| `cargo xtask kvm-smoke --fault-probe` | opt-in process-group fault proof (implies `--gui-dvm-surfaces`): writes the private `faultprobe-v1.env` contract so the `apps/faultprobe` session program forks one child per case: single-thread SIGSEGV, non-leader thread fault in a multi-thread group (one SIGSEGV, every sibling ESRCH), SIGKILL after the leader thread retired, fault racing `exit_group`. Requires `fault-probe: <case> ok` for all four cases in order and `fault-probe: all passed`; fails fast on `fault-probe: FAIL`. Earlier 1/2/4-vCPU guest runs passed (see git history for the 2026-11-15 run) | `build/kvm/` | `fault-probe: FAIL <case>`, missing `fault-probe: ... ok` marker |
| `cargo xtask kvm-smoke --app-dmabuf-probe` | opt-in app DMA-BUF proof: real export/present/release and forged-fd refusal, then a two-export backing copy. Requires matching revoke ACK and scrub for the real ranges and stale mmap refusal for each backing export. Virtual DVM uses a CPU control; see [app DMA-BUF](abi/app-dmabuf.md) | `build/kvm/` | probe error, wrong export or retirement, missing content proof |
| `cargo xtask kvm-smoke --gpu-pool-probe [--gpu-pool-mib N]` | opt-in A0v GPU pool proof on a **test-image DVM** (`RUSTOS_DVM_GPU_POOL_SIM=1` build, simulator DRM driver): bidirectional/ping-pong CPU↔DVM bytes, node steering, pin-vs-free, exit, fork non-inheritance, forced revoke on worker restart, forged extents refused. Pool is a tmpfs file seen as RustOS `--pmem` and a DVM NUMA node 1 zone; host attests header flags and descriptor. Never booted yet; see [A0v design](chrome-gpu-a0v-pool-window.md) | `build/kvm/` | any phase `fail`/missing, descriptor mismatch, kernel fault markers |
| `cargo xtask kvm-smoke --gpu-render-selftest` | opt-in DVM-only virgl render-node proof (implies `--gui-dvm-surfaces`, refuses physical GPU): the DVM runs `rustos-dvm-virtgpu-selftest` (raw `DRM_IOCTL_VIRTGPU_*`: GETPARAM, GET_CAPS, CONTEXT_INIT, RESOURCE_CREATE, MAP, fenced EXECBUFFER clear, TRANSFER_FROM_HOST with stride 0, WAIT) and the log must show ordered markers ending in `PASS ... fence=signaled readback=host` with nonzero pixels. This is the host-side semantics the future app render-node RPC (`gpu_rpc.rs`) forwards; no RustOS-side render node exists yet | `build/kvm/linux-dvm-serial.log` | any `FAIL stage=`, missing/misordered marker, unsignaled fence |
| `cargo xtask kvm-smoke --dvm-gpu-rpc` | opt-in fifth ivshmem channel (`RSDVMGR1`, 64 MiB; implies `--gui-dvm-surfaces`, no physical GPU, no `--recovery-probe`): requires the DVM to bind the fixed-header adapter, the render worker to advertise virgl capsets and observe `RUSTOS_READY`, which only an installed Ring0 transport writes, and the `apps/virtgpuprobe` session program (armed by a private `virtgpuprobe-v1.env`) to render a fenced virgl clear through `/dev/dri/renderD128` and read the host pixels back: `virtgpu: <case> ok` for every case and `virtgpu: PASS`. See [GPU render RPC](abi/gpu-rpc.md) | `build/kvm/linux-dvm-serial.log` | missing bind/ready/peer-ready marker, `virtgpu: FAIL <case>`, missing `virtgpu: ... ok` |
| `cargo xtask kvm-smoke --mesa-virgl-probe` | with `--dvm-gpu-rpc` (implied), also load the private LLVM-free virgl Mesa (`apps/mesavirgl`, `python3 tools/agent/build-mesa-virgl.py`) in the probe: EGL on GBM, a GLES2 shader triangle through a client array and a VBO, byte-exact readback, `GL_RENDERER` naming virgl. Adds `virtgpu: mesa-load/mesa-egl/mesa-draw ok`. Edits to DVM package C sources need `make -C driver-domains/linux rebuild-display` first (`kvm-smoke` does not rebuild the DVM) | `build/kvm/rustos-debugcon.log`, `build/kvm/linux-dvm-serial.log` | missing Mesa marker, `virtgpu: FAIL mesa-*`, GL_RENDERER not virgl |
| `cargo xtask kvm-smoke --app-dmabuf-virtio-gpu` | same app proof but require fenced virgl GPU copy with explicit upload/readback, expected foreign PRIME refusal, and exact RustOS byte comparison. No PCI passthrough or Chrome hardware qualification | `build/kvm/` | missing or wrong renderer, fence, PRIME result, data, or retirement |
| `cargo xtask kvm-smoke --chrome-gpu-launch-probe` | private offline launch of the imported signed Chrome entry without `--disable-gpu`. Runtimed accepts only the fixed `chrome-gpu-diagnostic-v1` profile for that package; it doesn't accept custom argv or change the signed launch catalog. Require eight virgl WebGL2 draws with fences, exact pixels and alternating occlusion results, committed local page pixels, and no host DRM submission errors. This is not a hardware compositor/raster or sandbox verdict | `build/kvm/` | network, physical device, or persistent disk requested; wrong catalog identity, browser or GPU process failure, wrong pixels or missing fences |
| `cargo xtask kvm-smoke --chrome-4k-probe <clip.webm>` | use the private offline Chrome profile with a local 3840×2160 WebM fixture (at least 11 s, at most 128 MiB); warm up for 2 media seconds, report the next 8 seconds with browser drop, callback/processing latency and buffering counters, uiserver profiling, and fenced DVM scanout stats. `--chrome-video-threads <1..=16>` overrides only the diagnostic's decoder count for A/B runs. Browser-reported presented frames and DVM page flips are separate metrics; exit 0 proves the playback window, not 60 FPS. No screenshot readback or injected UI load | `build/kvm/` | invalid geometry, incomplete sample, hidden page, Chrome/GPU failure or unsupported topology |
| `cargo xtask kvm-smoke --oom-hog --library-reclaim-probe --gui-dvm-surfaces --dvm-block-shmem` | opt-in reclaim proof (plain `--oom-hog` only): pagerd must log `pagerd: library cache reclaimed` and a live alias mapping must log one `library-map-probe: reclaim-survived sealed=A->B` with unchanged bytes and frames. `--library-map-probe` now also fails fast on its `FAIL` line instead of waiting out the timeout | `build/kvm/` | `library-map-probe: FAIL ...`, missing reclaim line |
| `cargo xtask kvm-smoke --rustos-vcpus 1 --mmap-cost-probe [--mmap-cost-sizes-mib 4,16,64,128] --gui-dvm-surfaces --dvm-block-shmem` | opt-in measurement (observation only, not a gate on speed): writes deterministic pseudo-random files (default 4/16/64/128 MiB, never in the library-cache manifest) into the per-run boot FAT volume plus the private `libmapprobe-v1.env` contract with `mode=mmapcost`; `apps/libmapprobe` maps each MAP_PRIVATE and logs one `mmap-cost-probe: size=... mmap_us= sparse_us= full_us= fork_us= free_before= free_after_mmap= ... free_after_unmap=` line per size (or `size=N FAILED stage= errno=`), then `mmap-cost-probe: done files=N`; xtask prints a table. Content is checked per touched page and by whole-file sha256. Cannot be combined with `--library-map-probe` | `build/kvm/` | `library-map-probe: FAIL <reason>` (data mismatch), missing `done` marker (a killed size) |
| `cargo xtask kvm-smoke --oom-hog [--rustos-vcpus N]` | memory-pressure proof: arms `apps/oomhog` (it touches memory from four threads until the allocator refuses them), then requires `rootd` to terminate exactly that pid once (`rootd: oom killed`), at least half its pages to return (`rootd: oom recovered`), and no panic, stall, or relay failure; the smoke's ordinary readiness still applies | `build/kvm/` | `oomhog survived` (governor did not act), `killed pid X, not the hog` (wrong victim), `no eligible victim`, or a runtime failure marker |
| `cargo xtask kvm-smoke --oom-hog-job-limit --gui-dvm-surfaces --dvm-block-shmem --expect "ipcbench: end" --timeout 30 --no-build --no-auto-verify` | opt-in 128 MiB application quota proof. First build with `RUSTOS_LOADERD_LIMIT_PROBE=1 RUSTOS_ROOTD_APP_LIMIT_PROBE=1 cargo xtask build`, then seal before SMP. Requires exact hog job/limit, near-limit accounting with physical headroom, four distinct checksum-framed vector-14 worker faults (SIGSEGV class), and no process objects/pages in the retired job. Both build flags are off by default; the mode cannot combine with watchdog proof | `build/kvm/` | missing/corrupt worker fault, wrong job/limit, physical OOM substitution, protected cleanup, or incomplete drain |
| `RUSTOS_FAULTS='rootd.memory.census=fail' cargo xtask kvm-smoke --oom-hog-watchdog` | ring0 OOM fallback proof: the injected `EIO` blinds `rootd`'s memory census, so the kernel watchdog (`oom-watchdog-kill`) must end exactly the hog after 3 s of sustained refusals, `oom-watchdog-recovered` must show 256 MiB or more back, and `rootd` must kill nothing; refuses to run without the fault rule | `build/kvm/` | `needs rootd blinded` (rule missing), `rootd killed a process although its census was supposed to be blind`, `watchdog refused ... service endpoint`, `oomhog survived` |
| `bash tools/bench/run-disk-bench.sh <seed\|rustos\|linux> <new-dir> [seed-image]` | [FAT32 disk suite](#fat32-disk-benchmark-suite) on isolated KVM images: sequential I/O, 4 KiB random I/O, and small-file copies. Checks the data and `fsync` results before accepting a sample. | `<new-dir>/sample.txt` plus guest logs | wrong filesystem, incorrect bytes, failed boot, timeout, or missing result |
| `cargo xtask bench` | boot the ordinary interactive topology with a 25s guest-readiness/end-marker limit starting after both guests spawn (build and host launch preparation excluded), then measure the full syscall/IPC probe table; compare only against a same-session control whose `vmexit_cpuid` anchor stays within 3% | `build/kvm/` | boot/readiness failure, missing `ipcbench: end`, or an unanchored comparison |
| `cargo xtask bench-components --rustos-vcpus <1\|8>` | diagnostic-only syscall/IPC component suite with a shared closed app/host contract, exact semantic checks, private source/ELF-bound archives and bounded linked disassembly; retain only completed component windows, explicitly defer UI investigation, never claim shipping acceptance | `build/bench-components/vcpu-<N>-<nonce>/report.json` | guest faults/exits, stale or changed source/images, malformed/partial samples or incomplete suite; a later UI readiness timeout is recorded separately and cannot produce product/HECS evidence |
| `cargo xtask bench --isolate-probe <name>` | run one probe with the mid-boot phase-counter drain and verify once-per-call IPC attribution | `build/kvm/` | unknown probe, missing phase evidence, or isolation ratio outside 0.95..=1.05 |
| `cargo xtask bench --rustos-vcpus <1\|8> --isolate-probe ipc_rt_intra_process_reply_recv --ipc-max-cycles 15000` | shipping-only IPC worst-case gate: rebuild, retain all 20,000 samples and the 50,000-sample CPUID anchor, require ordinary interactive readiness and end within 25s, then check raw `max <= 15000` invariant-TSC ticks independently on each topology | `build/kvm/` | diagnostic profiles, skipped/partial/duplicate/malformed results, readiness failure, or any raw maximum above the limit; percentiles/anchor normalization cannot substitute for max |
| `RUSTOS_LOCK_PHASE_PROFILE=true cargo xtask bench --isolate-probe <name>` | diagnostic-only tracked-lock phase/class/site census; it intentionally preserves complete counters and materially inflates latency | `build/kvm/` | absent phase rows, failed isolation, or treating instrumented ticks as shipping latency |
| `cargo xtask kvm-smoke --timeout 30 --gui-dvm-surfaces --dvm-network-shmem --dvm-block-shmem --recovery-probe all` | after positive readiness, abruptly terminate and relaunch the Linux DVM and then reboot RustOS in a fresh QEMU process; require fresh authenticated control, display, storage, and service epochs rather than old log markers | `build/kvm/` and private DVM apertures | stale evidence, peer-ID drift, missing revoke/rebind, failed authenticated relay, missing fresh boot/service markers, guest exit, or deadline |
| `cargo xtask kvm-smoke --timeout 30 --storage-dvm-only` | independently prove the virtual storage-DVM topology: authenticated peer readiness, exact signed geometry, first completion, and a generation-bound read-only media barrier without accepting unrelated UI/GPU markers; this is a transport-liveness check, not backing-image write-durability evidence | `build/kvm/` and private DVM block disk/aperture | missing block peer, malformed geometry/signature, absent completion/media barrier, guest exit, or deadline |
| `RUSTOS_FAULTS='block.flush=fail' cargo xtask kvm-smoke --timeout 30 --storage-dvm-only --storage-dvm-expect-flush-fault` | prove the same storage-DVM topology independently observes a live generation-bound completion and then reports media-barrier `DeviceFault` without emitting the success marker | `build/kvm/` and private DVM block disk/aperture | absent/competing fault rule, missing peer/geometry/completion/fault marker, impossible media-barrier success marker, guest exit, or deadline |
| `cargo xtask kvm-smoke --timeout 30 --gui-dvm-surfaces --physical-gpu <BDF> --gpu-firmware <TABLE>` | explicitly non-commercial physical-GPU lab run through the sealed device-profile registry; the current registered profile is AMD `1002:1900` with a relocated VFCT. QEMU 11.0 or newer uses IOMMUFD and VFIO PCI-BAR DMA-BUF mapping, executes the real `uiserver` GPU scene, and scans it out on the physical connector. Because this lane disables reset, an atomic boot-ID claim permits exactly one launch attempt per host boot. The runner never binds, unbinds, or resets the device and attaches no network device. Only `--physical-gpu`/`--gpu-firmware` are supported | `build/kvm/` plus the physical display | repeated launch in one boot, unknown/ambiguous profile, unsafe VFIO/IOMMUFD/profile firmware state, inaccessible per-device cdev, unavailable VFIO BAR DMA-BUF support, inherited memlock below 4 GiB, reset-dirty driver probe, missing end-to-end GPU completion, or guest exit; never counts as supervised reset/revoke evidence |
| `tools/prepare-physical-amdgpu-vfio-lab.sh [--check] [AMD_VFCT]` | prepare only GA403UM AMD `1002:1900` for the non-commercial physical-QEMU lab lane: require a pre-unbound or already-correct function, singleton IOMMU group, disabled reset and idle-D3, cleared bus mastering, limited cdev ACLs, inherited memlock, IOMMUFD probe, and physical dry-run; never unbinds, resets, starts QEMU, or admits another VFIO function | AMD `0000:65:00.0` VFIO binding and transient sysfs/ACL/rlimit state; `build/kvm/` dry-run inputs | wrong hardware, active host driver, another VFIO function, unsafe reset/DMA state, missing access, invalid VFCT, or failed dry-run |
| `tools/configure-amdgpu-vfio-early-bind.sh [--apply]` | plan by default; with `--apply`, install the exact GA403UM `1002:1900` vfio-pci ID/idle-D3 policy, amdgpu blacklist, and initramfs module entry, then update initramfs without touching the live driver | `/etc/modprobe.d/rustos-amd-vfio.conf`, `/etc/initramfs-tools/modules`, initramfs | wrong/multiple AMD displays, conflicting policy, modified owned file, duplicate module entry, or initramfs failure |
| `tools/remove-amdgpu-vfio-early-bind.sh [--apply]` | plan by default; with `--apply`, remove only the exact RustOS policy and exact initramfs module entry, update initramfs, and leave the live device untouched so amdgpu may bind on the next cold boot | same persistent files and initramfs | modified/foreign policy, duplicate entry, separate GRUB override, or initramfs failure |
| `cargo xtask kvm-run` | start the interactive Linux-DVM display session from the existing signed RustOS image; require a checksummed milestone from the kernel-identified WayClick main thread before the operator closes QEMU; plain WayClick debug text is not evidence. Record real pointer ingress and healthy idle UI ticks | `build/kvm/` including a bounded `failure-summary.json` on startup/stall failure | stale RustOS image, unavailable GUI backend, `/dev/kvm`, missing acceptance evidence when the window closes, or a guest exit |
| `cargo xtask kvm-run --build` | build/sign RustOS, verify the cached DVM, and start the interactive session at the default 16 vCPUs (`--rustos-vcpus <1..=16>`) and 4 GiB RustOS RAM (`KVM_RUSTOS_MEMORY_MIB` overrides it); sole VS Code F5 command. An unsealed `pr` profile produces a warning, not an automatic formal run or refusal; the session is not release evidence | signed RustOS image plus `build/kvm/` | build/sign failure, invalid cached DVM, guest/stall failure, or missing interactive readiness/input evidence |
| `cargo xtask kvm-run --build --no-auto-verify` | same interactive launch, but suppress the unsealed-profile check/warning; does not establish a seal | signed RustOS image plus `build/kvm/` | same build, DVM, guest, and readiness failures as above |
| `cargo xtask kvm-run --actual-size` | the interactive session with the QEMU window at exactly 1:1 instead of scaled to fit the host screen (the default `kvm-run` scales and hides the GTK menu bar so a 2560×1440 guest fits a smaller host screen) | as `kvm-run` | a host screen smaller than the guest clips the window |
| `cargo xtask kvm-run --physical-usb <BDF>` | non-commercial lab: the interactive session with one `vfio-pci`-bound xHCI controller (sole IOMMU-group member) attached to the DVM instead of the virtual DVM keyboard and pointer, so a physical USB keyboard and mouse drive the RustOS UI; no sealed profile, the binding is never changed | signed RustOS image, cached DVM, accessible `/dev/iommu` and vfio device node, large inherited memlock | non-xHCI or unbound controller, shared IOMMU group, no real pointer event before the window closes |
| `cargo xtask kvm-smoke --physical-usb <BDF>` | the same attachment for the bounded smoke; proves boot and the authenticated DVM input relay, not delivery of a real key | as above; not combinable with `--exercise-input`, `--min-ui-fps`, or `--storage-dvm-only` | same controller admission failures |
| `cargo run -p rustos-hostd -- discover` | read host IOMMU groups | none | IOMMU unavailable or unreadable sysfs |
| `sudo target/debug/rustos-hostd provision-authority` | explicitly initialize the root-owned persistent physical-device authority once, on an admitted local persistent filesystem | `/var/lib/rustos-hostd/` marker, inventory, leases, domains and locks | existing/lost-state ambiguity, mutable ancestors, tmpfs/ramfs/overlay/unknown filesystem; never run automatically to recover missing state |
| `cargo run -p rustos-hostd -- preflight --plan <file>` | require complete, non-protected IOMMU-group ownership and reject live `boot_vga`/connected DRM displays | none | incomplete group, declared host-critical BDF, or active L0 display |
| `cargo run -p rustos-hostd -- preflight-physical --plan <file> --dvm-artifact-manifest <file> --device-policy <file> --qemu <file>` | before any VFIO bind, validate topology, live display, lease-contained reset scope, DMA-safe VFIO bind configuration, at least 4 GiB soft memlock, exact policy/QEMU/bundle, exact checksummed AMD VFCT/ATOM VBIOS, and an empty IOMMUFD IOAS allocate/destroy probe | none | unsafe/mismatched runtime input, reset scope escaping the lease, insufficient pinning budget, idle-D3 DMA window, missing/mismatched VBIOS, or unusable IOMMUFD ABI |
| `cargo run -p rustos-hostd -- extract-amd-vbios --vfct <VFCT> --bdf <BDF> --output <ROM>` | extract one exact AMD APU VBIOS from a read-only VFCT snapshot into a new owner-private file for focused diagnosis; the subsystem pair must be exact or both VFCT fields must be zero | new 0600 ROM snapshot | bad ACPI checksum/bounds, wrong identity, partial/mismatched subsystem, duplicate image, invalid 0x55aa/ATOM header, symlink/mutable source, or existing output |
| `cargo run -p rustos-hostd -- prepare-amd-vfct --vfct <VFCT> --bdf <HOST-BDF> --output <TABLE>` | validate the host identity, relocate only its VFCT image BDF to fixed guest slot `0000:00:08.0`, recompute the ACPI checksum, and preserve the VBIOS bytes | new 0600 relocated VFCT table | any source validation failure, changed payload, invalid relocated checksum/identity, unsafe path, or existing output |
| `sudo target/debug/rustos-hostd probe-iommufd` | exercise one empty IOMMUFD IOAS allocate/destroy round trip without binding or opening a VFIO device | none | missing administrator access or incompatible IOMMUFD userspace ABI |
| `cargo run -p rustos-hostd -- supervise ...` | launch one signed display-only physical-device DVM with IOMMUFD, an exact private relocated AMD VFCT table supplied through ACPI at fixed guest BDF, authenticated readiness, private QMP/ACPI shutdown with actual-exit proof, bounded forced fallback, reset, and restore | private runtime record/VFCT/QMP endpoint and supervised QEMU | stale authorization, artifact/policy/QEMU/VFCT mismatch, absent IOMMUFD/reset, failed authentication, rejected/timed-out ACPI shutdown, signaled/nonzero QEMU exit, or quarantine |
| `cargo run -p rustos-hostd -- verify-artifacts --dvm-artifact-manifest <release/rustos-linux-dvm-x86_64.manifest>` | independently admit one staged self-contained schema-9 DVM bundle | none | mutable path, missing/extra metadata, or companion-file hash mismatch |
| `cargo run -p rustos-hostd -- recover --plan <file>` | reconcile a durable prepared/prelaunch/active intent; establish exact same-boot process exit where applicable, then fresh exclusive group ownership and reset, withdraw VFIO while still claimed, and journal restore/cleanup | removes runtime/lease/quarantine state only after the recoverable completion commit | stale identity, intervening owner, partial withdrawal/restoration, unverifiable aperture, unsupported reset or missing durable authority; failed proof retains quarantine |
| `cargo run -p rustos-hostd -- relay-input ...` | relay validated DVM Linux input into RustOS's fixed input ring | launch-owned ivshmem backing and doorbell | policy mismatch, malformed DVM event, or peer lifecycle failure |

Physical acquire/release/supervise/recover use the single provisioned authority
at `/var/lib/rustos-hostd`; alternate production state/runtime roots cannot
bypass group/BDF reservations. Raw `release --activate` is refused: use admitted
`recover`. A timeout or a historical reset record never proves current DMA
quiescence. Initial provisioning trusts the administrator's persistent-backing
choice; total loss of every record needs independent recovery, not automatic
reinitialization. See [DVM timeout recovery](dvm-timeout-recovery.md).

### FAT32 disk benchmark suite

Run from the repository root after `cargo xtask build`, with verified Linux
DVM artifacts and no concurrent `kvm-smoke`. Make a fresh seed; the earlier
4 MiB sequential-only seed is not compatible with this suite.

```sh
root=build/disk-bench-suite
mkdir -p "$root"
runner=tools/bench/run-disk-bench.sh
bash "$runner" seed "$root/seed"
for n in 1 2 3; do
    bash "$runner" linux "$root/linux-$n" "$root/seed/disk.img"
    bash "$runner" rustos "$root/rustos-$n" "$root/seed/disk.img"
done
python3 tools/bench/summarize-disk-bench.py "$root" linux rustos
```

RustOS runs only with the exact private KVM launch contract. Each sample
uses an independent copy of the seed's FAT32 data partition. Both guests use
one application vCPU and raw `virtio-blk` (`cache=none,aio=threads`, 512-byte
sectors) on the same host backing filesystem. Direct Linux boots the DVM
kernel in a 512 MiB guest; RustOS uses its normal two-vCPU storage DVM.

- **Sequential:** 16 MiB, 128 KiB `read`/`write` calls. The first read in a
  fresh guest and immediate repeat are separate. The new-file write rate
  includes the final `fsync`, but excludes open, close, and verification.
- **Random:** 512 unique, deterministic 4 KiB offsets, queue depth one.
  `pread` follows the sequential passes (not cold); `pwrite` overwrites the
  allocated output. Report loop IOPS and per-operation p99, plus write IOPS
  with the final `fsync` included; p99 itself excludes that barrier.
- **Small copy:** 1,024 files, 512 B to 4 KiB, spread across 16 directories.
  Includes directory creation, opens, read/write, and close, but not a
  per-file `fsync` or post-copy checks. It is a buffered workload, not a
  durability measurement.

All data checks (including `diskbench: mmap-coherent` for private COW,
shared writes, `msync` and truncate) are outside timed windows. The first read does not purge
physical SSD caches. These are KVM filesystem rather than bare-metal speeds
or power-loss results.

## VS Code F5 contract

The single F5 configuration, `RustOS: verified KVM desktop`, executes only
`cargo xtask kvm-run --build --rustos-vcpus 16`. The sixteen-vCPU option
keeps the interactive developer path on the maximum supported SMP topology and
therefore exercises SMP, but does not itself qualify it. A missing or stale
`pr` seal causes a warning and an unverified launch, not automatic verification;
run the PR gate explicitly before claiming release evidence. The option builds
and signs RustOS in-process,
then the runner verifies the existing signed Linux DVM bundle before QEMU
starts. The runner holds one nonblocking launch lock across build, shared-file
preparation, both QEMU children, and final evidence, and assigns a
process-scoped non-reserved DVM CID to each invocation. A second F5/smoke run
therefore fails before it can truncate logs or alias the prior vsock identity,
while an immediate sequential rerun does not reuse a retiring vhost-vsock CID.
There is no separately mutable pre-launch task. F5 must never run
`build-dvm`; DVM source changes use the explicit build-plan and stable-batch
lanes above. `kvm-run` keeps the interactive session operator-owned after
startup. During SMP qualification the runner records the guest timestamp but
does not terminate on an independent boot-to-UI deadline; `kvm-smoke` uses its
bounded outer process timeout for readiness and proof windows. Both commands
record per-step runtime trace deadlines as advisory: overruns are reported,
not rejected on timing alone. `kvm-smoke` still requires the applicable
readiness and proof markers within its outer timeout and validates their
causal order. The ten-second product ceiling remains a measured release
requirement, not an independent limit enforced by the smoke runner. The repository Cargo
config does not make optional `sccache`
availability a prerequisite for compiling xtask; developers may opt in with
`RUSTC_WRAPPER=sccache` when their environment supports it. The base
`tools/check-dev-environment.sh` gate checks the one-command launch contract,
rejects a reintroduced split task or `build-dvm`, and rejects any mandatory
repository `rustc-wrapper`.

If a guest exits before debugcon can publish a panic, one diagnostic rerun may
set `RUSTOS_KVM_QEMU_INT_TRACE=1`. The runner then records QEMU interrupt/reset
and KVM system-exit events in `build/kvm/rustos-qemu-int.log`; this opt-in trace
is never enabled in normal F5 or acceptance runs and is not success evidence.

## Tests and inventory

| Command | Use | Writes | Common failure meaning |
| --- | --- | --- | --- |
| `tools/check-dev-environment.sh [--ai] [--docs] [--formal] [--physical-gpu] [--release]` | read-only diagnosis of the pinned toolchain and only the optional host capabilities needed by the selected task | none | missing or wrong-version prerequisite; never installs tools or changes host state |
| `cargo xtask selftest` | host selftests for fault parsing, executable-image admission, ABI/layout, and runtime contracts | `target/` | contract/layout regression |
| `cargo xtask fuzz-host --target all [--corpus DIR]` | deterministic host fuzz smoke for fault rules, executable-image admission, project config, package/DVM manifests, and hostd parsing; replay seeds verbatim before mutation rounds, with corpus files sorted by path | `logs/` on crash | parser panic or invariant bug |
| `cargo xtask fuzz-host --target image-admission --iterations 1000` | exercise overflow, bounds, overlap, W^X, and entry-point admission without booting a guest | `logs/` on crash | shared ELF/PE admission panic or invariant bug |
| `bash formal/run-tlc.sh <model/name>` | exhaustively run one changed finite TLA+ model with automatic local CPU parallelism | temporary files only | invariant violation, malformed model, or unavailable pinned TLC input |
| `bash formal/run-spec-mutations.sh --id <mutation-id>` | rerun only a previously failed TLA+ mutation and its unchanged baseline during repair; it never overwrites full-corpus evidence | `build/formal/spec-mutations/<id>/` | a surviving mutant, timeout, unrelated invariant failure, or malformed counterexample |
| `bash formal/run-spec-mutations.sh` | kill the whole registered TLA+ mutation corpus; mutants run concurrently over private module/config/artifact copies while each stays a single-worker TLC run, so the invariant that rejects a mutant is unchanged, and any mutant that exhausts its pinned wall budget under load is re-adjudicated alone before it can fail the lane. `RUSTOS_SPEC_MUTATION_JOBS` overrides the default half-CPU share | `build/formal/spec-mutations/` | a surviving mutant, a mutant still timing out with the host to itself, an unrelated invariant failure, or a malformed counterexample |
| `bash formal/run-all-tlc.sh` | admit the 120-second, fail-closed PR set of critical TLA+ models at unchanged finite configurations, reusing only exact-input recent passes that retain the declared five-minute seal reserve; PR and SMP-iteration reciprocally reuse shared-model results under the identical execution policy, while every miss runs and `--profile nightly` runs the full registry without reuse | temporary files only | model failure, an invalid/expired/near-expiry cache followed by a failed rerun, a global wall-budget breach, or an unbounded/partial result |
| `bash formal/verify-all.sh --profile pr` | run the registered merge gate: selftest and exhaustive TLC first, then independent mutation, Loom/Shuttle/herd7, Kani/Verus, trace, dual-ABI, and recovery lanes concurrently with every child status collected before sealing; each lane and the sealed gate report `elapsed_seconds`, so the pole lane is readable from the output. Successful Kani package logs are content-addressed by the complete local Cargo dependency closure and proof/tool policy, so unrelated changes reuse them without weakening the fresh summary/seal requirement | `build/formal/`, tool caches including `build/formal/kani-cache-v1/` | invariant/proof/trace/reference/recovery/mutation failure, missing pinned tool, cache-key/input drift followed by a failed fresh proof, or any failed parallel lane |
| `bash formal/verify-all.sh --profile nightly` | add alternate TLC seed/simulation, Miri, Apalache, TLAPS, bounded Rust/C coverage-guided fuzzing, and instrumented address/thread profiles | `build/formal/`, tool/corpus caches | nightly bug-finding or proof lane failed; simulation/fuzz success is not proof |
| `bash formal/run-runtime-traces.sh` | generate concrete `runtime-control` source outcomes and replay them against the registered TLA action matrix | `build/formal/runtime-traces/` | source/spec classification drift or malformed trace |
| `bash formal/run-source-conformance.sh` | run the registry-scripted unique exact source decision witnesses for high-risk lifecycle, RPC, and IPC models; rejects duplicate and zero-test entries. The registry is read first and executed second, one `cargo test -- --exact` per package/feature selection rather than per row, so a witness shared by several models is built and run once; each registered name must still print its own passing libtest line and the executed count must equal the exact requested set | `build/formal/source-conformance/summary.json` | source/spec decision drift, duplicate/missing test, a witness that did not execute and pass, or an executed count that does not match the requested witnesses |
| `bash formal/check-system-flows.sh` | validate the machine-readable end-to-end requirement/hazard graph and every model/source/witness link | none | duplicate IDs, missing terminal path, unbounded timeout, absent model/source/test, or direct `.ko` lifecycle route |
| `formal/check-rust-source-contracts.py` | enforce critical/high Rust module contracts, unsafe documentation debt, and dead-code rationale; warn on new undocumented atomic ordering | none | undocumented boundary, new unsafe debt, or stale ledger |
| `bash formal/run-apalache.sh` / `bash formal/run-tlaps.sh` | run the typed symbolic-refinement pilots and the unbounded theorem pilot | `build/formal/{apalache,tlaps}/` | type/SMT/proof failure or missing hash-pinned tool |
| `bash formal/run-concurrency-triangle.sh` | run the bounded pre-QEMU Loom proof kernels, Shuttle PCT schedules, and mutation-sensitive pinned herd7 x86_64 litmuses; setup-herdtools.sh must first build the pinned local tool | `build/formal/{loom,shuttle,herd,concurrency-triangle}/` | source/model/flow drift, a concurrency assertion, a schedule/litmus timeout, missing pinned herd7, or a surviving order mutant |
| `bash formal/run-proof-index.sh` | validate and hash the closed Kani/Verus proof-retrieval graph before either proof lane | `build/formal/proof-index/summary.json` | unindexed/stale source or Verus file, missing Kani cover, unknown formal-model anchor, cyclic dependency, or forbidden trusted Verus shortcut |
| `bash formal/run-fuzz-smoke.sh` | run bounded libFuzzer campaigns over shared Rust admission and the exact Linux-DVM C GPU parser with ASan/UBSan | `build/formal/fuzz/`, ignored fuzz target | crash, sanitizer finding, compile failure, or wall-clock bound exceeded |
| `bash formal/run-sanitizers.sh --profile=all` | rebuild and execute registered critical/high host-testable Rust boundaries with the pinned address/thread instrumentation profiles | `build/formal/sanitizers/` | instrumented test failure, unsupported target, or per-target deadline |
| `bash formal/run-abi-differential.sh` | compare compiled RustOS Linux/Windows ABI constants and layouts with native Linux and MinGW/Wine reference probes; permit only exact expiring divergences | `build/formal/abi-differential/` | missing reference tool, ABI drift, stale divergence, or probe failure |
| `bash formal/run-recovery-scenarios.sh` | execute the bounded checkpoint, service-restart, and storage recovery matrix with exact source witnesses | `build/formal/recovery-scenarios/` | missing transition class, zero-test filter, failed terminal state, or deadline |
| `bash formal/run-implementation-mutations.sh --check` | validate every implementation-mutation row without invoking Cargo: a unique anchor uses `N`, an intentionally repeated anchor uses exact `N/M`, and duplicate mutation semantics are rejected | none | stale/ambiguous source anchor, wrong source/package path, duplicate ID, or duplicate mutation semantics |
| `bash formal/run-implementation-mutations.sh [--profile pr|nightly] [--only <id> ...]` | seal each resolved source offset/context/hash in an isolated live-tree copy, prove each shard's pristine-tree preconditions once per Cargo selection (listing) and once per registered witness (baseline) before any mutant runs, then inject each registered regression and require that exact witness to kill it: under `--profile pr`, rows whose mutated source file, witness test file, or TSV entry changed execute (`critical`/`high` survivors fail; `medium`/`low` warn), while `--profile nightly` (the default) executes the complete corpus with cache off (any survivor fails). See `docs/ai/formal-scope-policy.md`. Timeouts and runner interruption kill the runner-owned process group, including Cargo/libtest descendants, before returning; an exact-witness timeout remains a kill, never a detached CPU-burning test. PR reuse is keyed by the selected anchor context and literal exact-witness body, so an unrelated edit in a large scheduler file does not invalidate hundreds of decisions. The runner itself is sealed only through its `KILL_SEMANTICS` function bodies, not its whole file, and each kill is appended to `summary.partial.jsonl` so an interrupted lane resumes; shards balance whole-file groups by weighted package cost within disk and 2-GiB RAM budgets and default `CARGO_PROFILE_DEV_DEBUG=0` inside the runner target dir. Nightly sets `RUSTOS_IMPLEMENTATION_MUTATION_CACHE=off` | `build/formal/implementation-mutations/` | survived mutant, compile-only or foreign-target rejection, source-seal drift, ambiguous/missing witness, or an exact witness that did not execute |
| `cargo test -p contract-tests` | active DVM transport, user ABI, keyboard, boot-random, and fault-rule layout tests | `target/` | active contract/layout regression |
| `git diff --check` | whitespace sanity | none | trailing whitespace/conflict marker |

Do not rerun `cargo xtask build-dvm` for RustOS-only, documentation, formal,
manifest-consumer, or unrelated service changes. Reuse the verified artifact;
for a local DVM relay source change, use the matching `rebuild-*` target above
and then `cargo xtask verify-dvm`.

## DVM build-speed contract

Run `make -C driver-domains/linux build-plan` before any DVM integration build.
Its output is routing, not artifact evidence. `mode=full-output` is reserved for
a changed Buildroot/toolchain identity or a configuration transition whose
complete `BR2_*` diff cannot be admitted safely. Kernel source/config changes
select `linux+signed-kernel-modules+rootfs`; local relay changes select only
their package plus rootfs; overlay, post-build, and AMD firmware-policy changes
select rootfs only. The wrapper removes stale installed modules before the
kernel lane completes and writes cache stamps only after all release checks
succeed. Configuration-identity stamps are the exception: they are recorded
after successful Kconfig reconciliation so an interrupted build can resume;
they are routing state, not release evidence.

For a source-only edit under one local DVM relay package, `cargo xtask dev-plan`
puts `make -C driver-domains/linux dev-*` in `now` and the matching
`rebuild-*` in `stable-batch`. `dev-*` requires an unchanged, warm Buildroot
configuration and source tree; it refuses to fetch, reconfigure, clean, or
rebuild the host toolchain. It refreshes and compiles exactly one local package
against the cached sysroot, but intentionally does not create a rootfs,
manifest, or signed/release artifact.

After `dev-*`, `make verify`, `cargo xtask verify-dvm`, and every KVM command
fail closed until the matching `rebuild-*` succeeds. This prevents a fast
package result from being mistaken for a release image. Keep `rebuild-*` for
one stable change set, where it regenerates the rootfs and runs the full module
signature and artifact verification. This follows Buildroot's distinction
between package-only rebuilds and integration builds: <https://buildroot.org/downloads/manual/manual.html>.

The integration rebuild still has to regenerate the immutable initramfs. The
repository wrapper publishes schema-9 `.cpio.zst` with deterministic
`zstd -3 -T1`, removes any stale schema-8 XZ image, and hashes the result into
the release manifest. Do not call Buildroot directly: doing so bypasses the
packaging, stale-artifact rejection, and reproducibility contract. The single
compression worker deliberately makes the Zstandard frame independent of host
worker scheduling while retaining fast guest decompression.

An additive defconfig change preserves the cached Buildroot host toolchain only
when every changed symbol is a disabled-to-`y` transition named in
`driver-domains/linux/scripts/additive-package-cache-v1.txt`. That file contains only audited
target-only leaf packages that cannot alter feature detection or linkage of an
already-built package. The wrapper renders a separate desired configuration
and compares the complete `BR2_*` maps before building the new package and
rootfs. Value changes, missing keys, an unlisted package, architecture/toolchain
changes, package removal, or conservative driver source
identity changes force Buildroot's clean-output rebuild. Linux Kconfig/source
and host kernel-build header changes are isolated to the kernel and signed
module lane; AMD firmware lock and post-build changes are rootfs-only. This
matches the
[Buildroot incremental-build warning](https://buildroot.org/downloads/manual/manual.html):
package additions may be incremental only when existing optional consumers do
not need rebuilding; removals require a clean rebuild.

`BR2_CCACHE=y` and `BR2_CCACHE_USE_BASEDIR=y` keep object cache entries in
`driver-domains/linux/out/ccache`, outside the disposable
`buildroot-output` tree but inside the writable managed checkout. The wrapper
exports that directory explicitly so sandboxed builds cannot inherit an
unwritable home cache and fail halfway through LLVM. An operator may override
it only with `RUSTOS_DVM_CCACHE_DIR`. Use `ccache-stats` to measure whether a
repeated cold build is receiving real hits. After a completed build,
Buildroot's official `graph-build` facility may be run through the wrapper
during performance work to attribute duration by package; do not infer build
cost from artifact size.

The profile intentionally leaves `BR2_PER_PACKAGE_DIRECTORIES` disabled.
Buildroot's `.NOTPARALLEL` guard therefore serializes the package graph while
`BR2_JLEVEL=0` retains automatic parallel compilation inside each package.
Do not enable the documented experimental top-level parallel mode as a speed
shortcut; its per-package host/target directory semantics are not admitted by
the current overlay, signing, or verification wrapper.

The stronger cold-build optimization is a separately produced, checksummed
Buildroot SDK consumed as a custom external toolchain. Buildroot explicitly
recommends that backend when internal-toolchain rebuild time is excessive.
RustOS does not switch to it opportunistically: the SDK needs a pinned source
identity, relocation test, ABI/config equivalence check, and release provenance
before it can replace the current internal toolchain.

### Cold DVM integration runbook

Use this only when `build-plan` requires a cold/full integration build or when
producing the final appliance. Do not insert `clean` between these steps.

1. Confirm no DVM build process is live, then run `selftest-config-cache` and
   `build-plan`. Record the complete plan output.
2. Capture cumulative `ccache-stats` if the cached host tool exists. Do not
   reset a shared cache merely to obtain cleaner numbers.
3. Run exactly one `cargo xtask build-dvm`. If it is interrupted or a
   compile error is corrected, rerun that same command against the partial
   output; do not restart from an empty tree.
4. Only after success, run `ccache-stats`, `profile-build`, and
   `cargo xtask verify-dvm`. The timing graphs explain build cost; they do not
   prove runtime correctness.
5. Keep KVM and physical-device tests as separate gates. A successful image
   build never authorizes or proves VFIO binding, DMA-BUF scanout, FPS, reset,
   revoke, or recovery.

The signed DVM is verification-reproducible, not necessarily byte-identical
between independent builds: Linux may generate a new per-build module-signing
key. The release contract is the exact certificate-bound module verification,
locked inputs, normalized packaging, and artifact manifest. Never strip or
otherwise mutate a `.ko` after its signature is attached.

Schema 9 is an exact locked-input and artifact manifest, not a CycloneDX SBOM
or Buildroot `legal-info` bundle. Those standardized release-provenance outputs
require a separate schema/admission change and are not fabricated by this
build. Their absence does not invalidate the functional appliance build, but
the schema-9 manifest must not be described as standardized SBOM evidence.

Settle a physical-DVM kernel envelope before its first integration build. The
AMD display envelope explicitly pins ZONE_DEVICE page ownership, DMA-BUF/sync,
AMD DC/KMS, and the absence of nested VFIO/IOMMUFD, generic DMA heaps, userptr,
and diagnostic DRM providers. The post-build step seals AMDGPU firmware to
`board/amdgpu-firmware-1002-1900.txt`; changes to that rootfs-only profile
first reinstall the cached `linux-firmware` package into the mutable target
tree, then regenerate the image while preserving the host toolchain, kernel,
Mesa, and LLVM. This restoration is required because the previous post-build
pass deliberately pruned every firmware file outside the sealed profile.

`cargo xtask dev-plan` never executes the printed commands. `now` is the
edit-loop set. `stable-batch` is ordered and should run once after the related
source/config set settles. Override TLC parallelism only for diagnosis with
`TLC_WORKERS=<positive integer>`; `TLC_WORKERS=1` is the serial reproducibility
fallback. Impacted TLC models may reuse a recent exact closed-input individual
proof; a miss always falls back to the full model, not a partial result. This
does not change PR/SMP/nightly model selection or seal requirements. Native
witnesses are batched only within a package/feature pair, preserving feature
resolution; `kernel-ps` architecture fixtures remain serialized.

`RUSTOS_KVM_TIMINGS=1 cargo xtask kvm-smoke ...` prints opt-in host preparation,
probe and evidence timestamps. These include file hashing and must not be
reported as guest boot latency. Guest milestones remain a separate clock.

## KVM smoke arguments

- `kvm-smoke` requires read/write `/dev/kvm` and `/dev/vhost-vsock` access plus
  `qemu-system-x86_64`; it does not alter host hypervisor configuration.
- Headless virgl smoke discovers exactly one direct, read/write AMDGPU render
  node by sysfs vendor and bound-driver identity, then pins that exact path in
  QEMU's EGL backend. Render-node numbering is not an ABI; zero or multiple
  AMDGPU candidates fail closed. QEMU GTK has no `rendernode` option, so
  `kvm-run` resolves the already-validated node back to its canonical sysfs PCI
  identity and pins Mesa OpenGL selection with exact-address `DRI_PRIME`.
- The Linux DVM disables q35's implicit i8042 controller and exposes one
  explicit virtio keyboard plus one absolute virtio tablet. Virtual-display
  launches register `dvm-virtio-gpu` first and bind both input devices to its
  head 0; this prevents PS/2/virtio source ambiguity and cross-console input.
- Interactive input keeps the fixed L0 ivshmem producer peer alive for the
  entire QEMU session. A bounded DVM-vsock setup timeout retries only the
  authenticated stream. The broker retains each fixed peer's eventfd lease
  across a QEMU process replacement, but never reassigns that logical ID or
  accepts a third peer; shared transport generations, not socket reconnect,
  decide whether old work is admissible.
- `--timeout <seconds>` is bounded to `1..=180` (default 120). It bounds boot,
  readiness, and active proof collection after launch preparation, not image
  build time. `--smp-iteration` restricts it to at most 30 seconds.
- `--storage-dvm-only` enables the private block aperture and removes only the
  unrelated GPU-scene/compositor acceptance requirements. It still requires
  RustOS boot/provenance, the authenticated DVM control handshake, both block
  readiness markers, the first completion, exact live geometry, and storaged's
  generation-bound read-only media barrier. This is transport-liveness
  evidence, not backing-image write-durability evidence. It cannot be combined
  with UI, input, network, FPS, or physical-GPU proof options.
- `--storage-dvm-expect-flush-fault` is valid only with
  `--storage-dvm-only` and exactly one active `block.flush=fail` rule. It
  replaces the positive E2E marker with the exact live-generation injection
  marker, retains peer/geometry/first-completion admission, and fails
  immediately if a media-barrier success marker appears.
- The default marker is `rootd: core services ready, spawning initd via loaderd`;
  its kernel-stamped `product-root-core-ready` record is equivalent. Because
  the bounded observability channel may drop one contended record, the strictly
  later kernel-stamped `product-init-identity-ready` milestone also proves this
  gate: rootd cannot spawn initd before the core-ready transition. Repeat
  `--expect <marker>` for each additional RustOS milestone.
- `--dry-run` verifies DVM artifacts and prepares `build/kvm/` without
  launching QEMU. It creates missing log files but never truncates evidence
  from the preceding real run; only a new real launch rotates the active log
  set.
- Physical-GPU smoke readiness treats any compositor `offline` record as a
  terminal failure and requires four consecutive zero-copy frames with GPU and
  present fences. Four frames traverse the three-slot pool and prove one slot
  reuse; this is a lifecycle smoke gate, not sustained-FPS evidence.
- The DVM's `agent-v1-control` contract makes a host-authenticated KVM-vsock
  health, PCI-inventory, driver-inventory, and `input-stream` handshake. L0 validates keyboard
  and relative-pointer evdev records before forwarding sequenced, checksummed
  RDI1 version-3 records into an L0-owned 128 KiB fixed ring, then signals RustOS's one
  MSI-X eventfd; no QMP socket is launched and the DVM never maps the ring.
  L0 releases tracked keys/buttons when the DVM stream ends. The smoke
  establishes the relay but does not synthesize input, so a live event still
  needs a real input source assigned to the DVM. It is not storage or
  PCI-passthrough validation.
- `--gui-dvm-surfaces` adds the private launch-owned production
  `ivshmem-doorbell` topology to both KVM guests. Both its writable control BAR
  and separate pixel backing live in the same owner-only tmpfs directory so a
  physical VFIO device can pin every guest RAM section through IOMMUFD. Its broker accepts exactly
  two same-UID QEMU peers and two fixed reverse-vector meanings, then passes
  only the host-created control records and eventfds. A separate 512 MiB
  cacheable pixel backing is writable in RustOS QEMU and read-only/ROM in the DVM.
  RustOS copies a complete immutable 2560×1440 BGRA snapshot, fences the slot,
  then rings the DVM; the Linux relay reconstructs a
  pre-load invitation through its validating UIO module, returns a readiness
  acknowledgement bound to that exact generation, and permits one validated
  RELEASE until the host ACK. The second reverse vector revokes availability;
  a replacement relay must revoke any inherited confirmation, RustOS increments
  the context epoch, and the newest complete READY slot is re-invited even when
  the desktop is idle. The module exports each page-aligned slot as a DMA-BUF whose device
  mapping is read-only. The module retains a DMA-BUF exporter, but the current
  GPU-command relay does not import those GUI surface slots: the former branch
  was unreachable under the mandatory nonzero V3 atlas header and has been
  retired. QEMU validates staged atlas upload plus fixed GLES composition and
  must report `source-path=staged-copy zero-copy=0`. Physical AMD read-only
  atlas import, GPU composition, and atomic scanout have an explicit
  authenticated physical-AMD relay mode. `physical-gpu-status.md` records the
  observed physical run and remaining unaccepted performance/lifecycle gates;
  this KVM command must not bind a physical GPU or claim their evidence. V2,
  polling, synchronous `DirtyFB`, a CPU-frame renderer, and a native-GPU
  fallback are rejected. The NVIDIA
  package admits only the exact 580.173.02 open-module/GSP pair and excludes
  UVM/CUDA; redistribution authorization remains a separate release gate.
  This KVM command does not imply physical GPU passthrough; the separate signed
  `rustos-hostd supervise` lifecycle owns that evidence.
  This KVM validation profile exposes guest x2APIC. RustOS runs it in
  physical mode without interrupt remapping, which addresses APIC IDs below
  256 with the same 8-bit MSI destination format as xAPIC; a CPU with a larger
  x2APIC ID fails local-APIC admission. The `local-apic-mode` boot milestone
  records the chosen mode (1 xAPIC, 2 x2APIC).
- `--exercise-input` is the explicit exception for bounded integration tests.
  It adds a DVM kernel command-line flag; the DVM agent then creates a local
  `uinput` device and consumes it through its ordinary evdev relay. RustOS
  must log both ring-3 `inputd` keyboard and pointer ingress markers. It emits
  no printable key or click: one F12 proof is followed by pointer-only motion,
  tracing a 192-pixel square, so the test cannot type into a focused shell or
  masquerade as a trembling cursor. It neither enables QMP nor a host-to-DVM
  input endpoint, and normal DVM boots do not run this self-test.
- `--dvm-network-shmem` adds a private 512 KiB fixed-ring aperture to each
  guest. The default is the one-vector MSI-X doorbell transport (event-driven,
  ~2 ms local RTT); `KVM_DVM_NETWORK_DOORBELL=0` selects the polling-only
  `ivshmem-plain` path (netd 10 ms cadence, ~12 ms RTT) for comparison. The
  ring format is identical. RustOS owns
  only bounded Ethernet-frame ring access;
  Linux owns the virtio-net NIC and raw socket relay; `netd` retains socket/TCP
  policy. RustOS has no native virtio-net device in this topology.
  The default QEMU backend is slirp. For explicit local comparisons, see
  [the pinned patched passt helper](../../tools/kvm-passt/README.md); it
  changes only the virtual DVM backend selected through `KVM_QEMU_BIN`.
- `--exercise-network` requires both `--gui-dvm-surfaces` and
  `--dvm-network-shmem`; the GUI provider is required because runtimed admits
  the app catalog only after UI readiness. The option changes only the private
  KVM disk copy so the existing `netprobe` reaches the QEMU gateway.
  Passing requires the normal app result plus nonzero producer and consumer
  counters in both bounded rings. It is an Ethernet transport proof, not a
  physical NIC assignment or an L0 network control plane.
- `--exercise-google-ping` additionally opts into external Internet access and
  requires `--exercise-network`. It enables guest libc IPv4 resolution of
  `google.com`, then requires a checksum/source/identifier/sequence/random-payload
  verified ICMP Echo Reply. It never substitutes host ping or TCP reachability.
  The ordinary gateway lane remains offline and deterministic. Example:
  `cargo xtask kvm-smoke --timeout 45 --rustos-vcpus 1 --gui-dvm-surfaces --dvm-network-shmem --dvm-block-shmem --exercise-network --exercise-google-ping`.
- `--net-bench` requires `--exercise-network`. The private acceptance contract
  gets `net_bench=1` and runtimed sets `RUSTOS_NETPROBE_BENCH=1` for netprobe,
  which runs a 127.0.0.1 benchmark through the whole local INET path before
  its gateway probe: TCP 16 MiB stream through `poll`+`recv` and through blocking
  `recv` (with receive-gap counts), TCP and UDP 64-byte request/response
  latency, per-call cost of an empty UDP `recv`/`poll(0)`, and a 2000-datagram
  UDP burst drained concurrently. xtask prints each `netprobe: bench` line once
  and requires `bench end tcp=ok udp=ok`. Transfer correctness is a gate;
  latency and bandwidth numbers remain measurements, not gates. Example:
  `cargo xtask kvm-smoke --timeout 170 --rustos-vcpus 1 --gui-dvm-surfaces --dvm-network-shmem --exercise-network --net-bench`.
  For a native comparison, compile the same `apps/netprobe/netprobe.c` with
  `gcc -O2 -pthread` and run the resulting probe with `--bench-only` (no
  external network). Report host CPU affinity separately from guest vCPU count.
- `--dvm-net-bench` (requires `--net-bench`) additionally verifies an 8 MiB TCP
  upload and download from the RustOS guest through the DVM Ethernet aperture
  and passt to a private host-loopback peer. A per-run port and cookie are
  passed only to netprobe via the private acceptance file. Both endpoints
  check the byte pattern and end of stream; no internet server is contacted.
  The `dvm_tcp` result gives upload and download times separately, alongside
  run-wide DVM ring counters (which include control traffic). This is a
  transport baseline, not physical-NIC or offload proof.
- `--min-ui-fps <fps>` enables both `RUSTOS_UI_PROFILE` and
  `RUSTOS_WAYCLICK_PROFILE` only in the private KVM disk copy by replacing the
  equal-length disabled values. It also attaches the DVM block aperture because
  the profiled apps are admitted from the mutable DVM-backed volume; an
  embedded-volume or retry-only success is forbidden. It never alters the
  release boot image. The
  proof requires the requested number of consecutive one-second windows for
  uiserver render/input health, balanced WayClick commit/frame-callback/
  buffer-release progress whose exact aggregate reaches the requested rate,
  whose individual windows remain at or above 80% of that rate, and whose
  callback gap is at most 50 ms. When enabled, it also requires DVM runtime plus
  atomic-page-flip relay throughput. One subsystem passing
  cannot mask another subsystem's failure. Timeout diagnostics include the
  observed WayClick rate range, callback gap, and redraw maximum before the
  focused log paths. The range includes non-one-second startup windows; compare
  their elapsed time with later one-second windows before attributing a stall.
- `--rustos-vcpus <1..=16>` selects the RustOS guest topology (default 16).
  A topology choice alone is not qualification: accepted SMP evidence requires
  the matching formal seal and bounded per-CPU runtime proof.
- `--repeat <1..=64>` boots the same topology repeatedly, prints each run's
  outcome, and names every failed run's panic line and archived debugcon log.
  A defect that appears in one boot of six is a *rate*, and one run cannot
  measure it. Repeating the lane in a shell loop instead loses each failing
  run's debugcon log to the next run's truncation, which is exactly the
  evidence a rare defect leaves behind.
- **Ordinary multi-vCPU launches do not auto-seal.** `kvm-smoke` and `kvm-run`
  warn on missing/stale `pr` evidence and may launch unverified. Only multi-vCPU
  smoke with `--smp-iteration` (including `--smp-ring3-qualification`) runs its
  profile's verification command before the repeat loop. `--no-auto-verify`
  skips that repair, but iteration/qualification still validate the seal before
  launch and success publication; it merely suppresses the check/warning on
  ordinary launches. Push/release claims require an explicit matching PR gate.
  Do not edit source-binding inputs while a sealed lane runs; exempt prose is
  listed in `formal/binding-exempt-paths.txt`.
- `kvm-smoke` refreshes the signed boot image before copying the disk.
  `--no-build` deliberately boots the artifact already on disk; use it for
  custom probe builds and report that choice. `kvm-run` instead reuses the
  image unless passed `--build`. Neither command rebuilds the Linux DVM.
- A defect that appears in roughly one boot of ten is a reproduction question,
  not a measurement one: `cargo xtask soak --runs 25 --rustos-vcpus 8` repeats
  the bench lane, keeps going past a failure, and names every failed run with
  the guest's own panic line. Each run's debugcon log is archived to
  `build/kvm/debugcon-history/` (newest 48) *before* a launch failure is
  propagated, so the failing run's evidence survives the next run's truncation.
  `soak` derives no measurement of its own; the per-run `bench` tables remain
  the only measurement surface.
- WayClick first-frame acceptance for smoke, recovery and interactive sessions
  requires a checksummed `product-first-frame` milestone with the WayClick
  source tag. The kernel stamps it only for the exact current WayClick
  executable and its main thread. Neither the launch log nor the application
  debug line is required. This is not a substitute for GPU/DVM readiness.
- A failed virtual KVM readiness/recovery probe now captures CPU registers and
  a closed set of linked kernel owner/wait/RTC scalar tables before teardown.
  Wait-handle indices also select at most 64 raw IPC slab rows; exact linked
  slab sizes are checked, heap/user pointers are never followed, and candidate
  handle words are not claimed as live identities. Up to 24 Local-ready or
  blocked non-receive continuations share a budget of at most 1024 bytes each
  captured within their original published usable kernel-stack bounds. Current
  saved frames are excluded: they are not the live CPU RSP. No user stack,
  guard page or unwinder pointer is followed. Layout drift makes collection partial, never changes the
  probe's result.
  `build/kvm/failure-snapshot-<nonce>.log` is private, unique, exact-kernel-SHA
  diagnostic evidence. Monitor reads/writes use the full remaining collection
  deadline; the artifact records `collection=complete` or `collection=partial`
  with its error, and runner diagnostics report the matching status. Output
  remains bounded. This happens only after failure is latched, never pauses a
  successful or physical-device run, never retries readiness, and cannot publish
  acceptance. HMP `stop`, `cpu`, `info registers`, and `xp` follow the
  [QEMU monitor reference](https://www.qemu.org/docs/master/system/monitor.html).
- `formal/binding-exempt-paths.txt` lists the prose documents excluded from the
  verification-run source binding, so editing them does not invalidate a seal
  and refuse the next `cargo xtask bench`. `formal/check-binding-exemptions.py`
  proves nothing under `formal/` or `tools/` reads an exempt path; adding a
  document that any lane consumes fails the gate. Every Python consumer of the
  binding shares `formal/source_binding.py`, and the Rust comparison in
  `tools/xtask/src/formal_contracts/evidence.rs` reads the same list -- four
  copies of one hash was four chances to disagree, and a disagreement fails
  every binding check at once.
- Iterative SMP debugging uses `bash formal/verify-smp-iteration.sh` followed
  by `cargo xtask kvm-smoke --timeout 30 --rustos-vcpus <1|2|4|8>
  --smp-iteration --smp-ring3-qualification --smp-evidence-cohort <32hex>`.
  The exact-tree seal covers source conformance and the
  bounded high-risk SMP model set. `--smp-iteration` rejects runs longer than
  30 seconds and cannot be combined with FPS, recovery, or physical-GPU
  acceptance. Its TLC sub-lane reuses only exact-input recent passes and runs
  every changed or invalid model. Remove it and use the full PR seal for any
  release claim.
- A full-minute active proof uses
  `cargo xtask kvm-smoke --timeout 90 --gui-dvm-surfaces --min-ui-fps 55
  --ui-proof-windows 60`. The 90-second host deadline includes boot and
  readiness headroom; acceptance still requires 60 consecutive one-second
  uiserver, WayClick, input, and DVM-relay samples. This longer host bound does
  not widen any guest service deadline.

## L0 VFIO lifecycle

- `rustos-hostd acquire --plan <file>` is dry-run by default. Production
  activation requires the detached release signature, pinned keyring, exact
  artifact manifest, schema-3 AMD physical-display device policy, and fleet policy. Unsigned device
  binding is unavailable. Before writing a prepared lease or changing any
  driver binding, activation also runs the same physical runtime preflight
  against `--qemu`; an absent `/dev/iommu` therefore cannot detach the GPU.
- `supervise` accepts only an already-active, signed display-only lease and a
  policy whose QEMU digest matches the root-owned executable. It uses one
  non-identity IOMMUFD VFIO address space, a durable pre-exec runtime identity,
  authenticated readiness, five fresh consecutive physical page-flip evidence
  samples meeting signed throughput/latency bounds, bounded process teardown,
  and group reset before launch and before restore.
- Never assign the host boot disk, active host display, or a mixed/protected
  IOMMU group. `recover` is the crash path; `release --activate` is only for a
  prepared lease or a known non-running active lease. Both retain the durable
  lease on any reset/restore failure.

## Do not run

- destructive git commands unless explicitly requested.
- formatters that rewrite files unless the task is implementation, not
  planning/review.

## Docs verification

- `.claude/hooks/selftest.sh` for the versioned agent/hook policy bundle.
- `mdbook build` if `mdbook` exists.
- `python3 tools/agent/check-doc-layout.py` checks local Markdown links and
  heading targets under `docs/` and `formal/`; `--selftest` tests the checker.
  Check root docs and skills separately when their links change.
- Human docs should include `[English](#english) | [한국어](#korean)`.

## Fast context commands

- Prefer symbol-aware search (Serena MCP) for symbols and local `rg` for raw
  `symbol_or_path` matches under `kernel`,
  `services`, `tools`, `libs`, `drivers`, and `apps`.
- `find kernel -maxdepth 4 -name api.rs | sort`
- `find . -name RUSTOS.package.toml | sort`
- Search for `enum XtaskCommand|struct Config|enum PackageKind` under
  `tools/xtask/src`.
- Read `START..END` only after search finds the relevant line range.
- Prefer scoped file-listing search (`rg --files`) over recursive `ls` or
  broad `find`.

## GRUB Secure Boot debug environment

- `cargo xtask build` creates a local dev GRUB signing key under
  `build/dev-grub-gpg` when `RUSTOS_GRUB_*` is unset.
- `grub-file --is-x86-multiboot2 build/image/nucleus.elf`
- `gpg --homedir build/dev-grub-gpg --verify build/image/nucleus.elf.sig build/image/nucleus.elf`

## KVM display boot loop

1. Reuse a verified DVM (see [DVM build-speed contract](#dvm-build-speed-contract)).
2. `cargo xtask kvm-smoke --timeout 30 --expect 'runtimed: bootstrap ui done'`
   refreshes the RustOS image itself; use `--no-build` only for an intentional
   prebuilt probe image.
3. Search the relevant log for
   `error: no suitable video mode|boot framebuffer|virtio-gpu|virtio register|DisplayUnavailable|uiserver|panic|scheduler invalid`.

## Generated path exceptions

Generated/vendor paths are not patched as a shortcut. The exceptions here are
limited to `logs/` for run/debug failures,
`build/image/system/registry/` for stage/registry verification, and `vendor/`
for firmware/module packaging; none permits editing generated/vendor output.
