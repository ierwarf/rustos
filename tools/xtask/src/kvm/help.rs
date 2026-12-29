// SPDX-License-Identifier: MIT

pub(crate) fn print_kvm_smoke_help() {
    println!(
        "\
usage: cargo xtask kvm-smoke [options]

Boots the Linux DVM and RustOS concurrently with Cloud Hypervisor/KVM. This verifies the
host-authenticated Linux-DVM input relay endpoint and RustOS's dedicated
framed virtual input transport. It does not synthesize external input.

options:
  --timeout <seconds>  bound boot, readiness, and active proof collection
                       (1..={MAX_SMOKE_TIMEOUT}, default {DEFAULT_SMOKE_TIMEOUT})
  --expect <marker>    require an additional RustOS debugcon marker (repeatable)
  --expect-dvm <marker>
                       require an additional Linux-DVM serial marker (repeatable)
  --exercise-input     run the DVM's bounded evdev loopback self-test and require
                       RustOS inputd keyboard and pointer ingress markers
  --exercise-network   run netprobe through netd and the DVM Ethernet ring;
                       requires --gui-dvm-surfaces and --dvm-network-shmem
  --exercise-google-ping
                       opt in to external DNS resolution and a verified Google
                       ICMP Echo reply; requires --exercise-network (not offline)
  --net-bench          run netprobe's 127.0.0.1 TCP/UDP throughput and latency
                       benchmark before the gateway probe and print its
                       results; requires --exercise-network
  --dvm-net-bench      additionally verify an 8 MiB TCP transfer each way via
                       DVM and a private host-loopback peer; requires --net-bench
  --ipcbench-probe <name>
                       restrict the `ipcbench` session-startup harness to one
                       named probe, so the in-kernel `ipc-call-phase-*` and
                       `usermem-phase-*` counters it charges belong to that
                       probe alone for the whole boot
  --oom-hog            arm the `oomhog` session program, which touches memory until
                       the allocator refuses it, and require the root supervisor
                       to terminate it (`rootd: oom killed`) while the desktop,
                       driver-domain relay, and every service keep running
  --oom-hog-job-limit  require four framed hog page faults at the 128 MiB job
                       quota, physical headroom, and a zero-charge retired job;
                       build first with RUSTOS_LOADERD_LIMIT_PROBE=1 and
                       RUSTOS_ROOTD_APP_LIMIT_PROBE=1 (both off by default)
  --job-policy-probe  require hierarchical JobPolicy ABI and framed Current-cache
                       deny/restore proof; build with RUSTOS_ROOTD_POLICY_PROBE=1
                       (off by default), separate from memory/process stress
  --proc-stress        arm the `procstress` session program (fork, copy-on-write,
                       mmap/mprotect/munmap churn from many threads) and wait for
                       it to finish; used to reproduce scheduler and TLB panics
  --local-fd-probe     arm the `localfdprobe` session program: kernel-local pipe/pipe2
                       and eventfd/eventfd2 semantics (EOF, EPIPE/SIGPIPE, atomic and
                       partial writes, blocking wakeups, dup/fork/exec, poll/epoll);
                       fails fast on `localfd: FAIL`, requires `localfd: PASS`
                       (implies --gui-dvm-surfaces)
  --chrome-probe-persist first|second require that persistence phase (also requires
                        --chrome-compat-probe and --os-disk)
  --chrome-compat-probe arm the `chromeprobe` session program: Chromium-class Linux
                       surface (tmpfs /tmp,/dev/shm,/run semantics, /data persistence,
                       POSIX/OFD/flock locks, AF_UNIX seqpacket/SCM_RIGHTS/abstract
                       sockets, rtnetlink dumps, mremap/mincore/mlock, /proc/self,
                       fd identity, sendfile); per-case `chromeprobe: <case> ok|FAIL`,
                       fails fast on `chromeprobe: FAIL`, requires `chromeprobe: PASS`
                       (implies --gui-dvm-surfaces and --writable-storage; with
                       --os-disk and explicit first/second phases prove persistence)
  --fault-probe        arm the `faultprobe` session program: process-group fault
                       semantics (a fault in any thread kills the group once with
                       SIGSEGV and every sibling is gone, a leader-retired group
                       stays killable, fault vs exit_group reports one outcome);
                       fails fast on `fault-probe: FAIL`, requires
                       `fault-probe: all passed` (implies --gui-dvm-surfaces)
  --kernel-stack-guard-fault-probe
                       negative fault proof: require an IST2 hardware `#PF`
                       guard-page diagnostic without `#DF` escalation; run as
                       RUSTOS_FAULTS='kernel.stack.guard_fault=fail'
  --library-map-probe  arm the `libmapprobe` session program: two processes map a
                       pagerd-warmed library, share its physical frames, isolate a
                       private write, and release on exit; needs the storage-backed
                       graphical session (implies --gui-dvm-surfaces)
  --library-reclaim-probe
                       with plain --oom-hog: the probe holds a live alias mapping
                       while pagerd reclaims library objects under pressure
                       (`pagerd: library cache reclaimed`); the mapping must keep
                       its bytes and frames (`library-map-probe: reclaim-survived`)
  --mmap-cost-probe    measure (not change) the current cost of mapping a large
                       non-warmed file MAP_PRIVATE: writes deterministic files
                       (default 4,16,64,128 MiB, `--mmap-cost-sizes-mib A,B,..`)
                       onto the per-run boot volume and arms `libmapprobe`
                       `mode=mmapcost`; prints a table and `mmap-cost-probe:`
                       lines (mmap/sparse/full touch, fork, free pages; implies
                       --gui-dvm-surfaces)
  --app-dmabuf-probe   boot with the app DMA-BUF aperture and arm `apps/wayclick` to
                       allocate an app DMA-BUF through devmgrd and the DVM exporter,
                       present it through zwp_linux_dmabuf_v1, prove a forged fd is
                       refused, and require export/import/release/revoke/scrub.
                       Also verify a two-export cross-VM copy: CPU control for
                       virtual DVM or fenced physical AMD GPU for VFIO
                       (implies --gui-dvm-surfaces).
  --app-dmabuf-virtio-gpu
                       implies --app-dmabuf-probe; instead of the CPU control,
                       stage through virgl textures on virtio-gpu, require the
                       GPU fence and readback, and check foreign PRIME support.
                       Never uses PCI passthrough or qualifies Chrome GPU use.
  --release-stage-probe
                       put a signed release bundle on the volume and require
                       initd -> loaderd -> rootd to verify and stage it; build
                       first with RUSTOS_INITD_RELEASE_PROBE=1 and
                       RUSTOS_LOADERD_TEST_RELEASE_KEY set to the
                       public test key printed by `cargo xtask kvm-smoke
                       --print-release-probe-key` (never ship such an image)
  --oom-hog-watchdog   like --oom-hog, but require the ring0 watchdog to end the
                       hog while rootd is blinded; run as
                       RUSTOS_FAULTS='rootd.memory.census=fail'
  --min-ui-fps <fps>   enable the private KVM-only UI profiler and bounded DVM
                       uinput/evdev load, then require three high-volume input
                       windows, WayClick commit/frame-callback windows, and three
                       accepted DVM atomic-page-flip relay samples at or above
                       this integer FPS; virtual display proof uses QEMU GTK,
                       while --physical-gpu observes the physical KMS path
  --ui-proof-windows <count>
                       require 3..={MAX_UI_FPS_ACTIVE_WINDOWS} consecutive one-second UI/input
                       and DVM relay samples (default {DEFAULT_UI_FPS_ACTIVE_WINDOWS}); requires
                       --min-ui-fps and supports bounded active soak proofs
  --recovery-probe <dvm-restart|rustos-reboot|all>
                       after initial readiness, force an abrupt Linux-DVM exit
                       and/or restart RustOS in a fresh QEMU process;
                       require a new authenticated epoch and full readiness
  --host-cpu-pressure <percent>
                       timing profile for readiness claims: keep this percent
                       (1..=100, rounded up to whole cores) of the host cores
                       the run may use 100% busy, one pinned worker per core,
                       for the whole run including every --repeat boot. The
                       default is the idle-host profile. Not combinable with
                       --smp-iteration, whose sealed evidence does not record
                       the profile; ignored by --dry-run
  --hold-seconds <seconds>
                       observe mode: after readiness is accepted keep both guests
                       up this many seconds (1..={MAX_SMOKE_HOLD_SECONDS}) on top of the --timeout readiness
                       budget, then pass only if no guest exited and no startup,
                       stall, crash or display failure appeared and every accepted
                       marker still holds; logs stay in build/kvm. Implies
                       --gui-dvm-surfaces; refused with --storage-dvm-only,
                       --recovery-probe, --min-ui-fps and --smp-iteration
  --launch-desktop <id.desktop>
                       private KVM-only request: runtimed launches this registered
                       desktop entry (e.g. chrome.desktop) once the UI is ready,
                       through its normal launch path, and the run requires its
                       `launched` record. Implies --gui-dvm-surfaces; an id that is
                       malformed or absent from the staged registry is refused
                       before boot. Refused with --storage-dvm-only/--smp-iteration
  --screendump <path>  capture the live virtual DVM scanout to P6 PPM before
                       shutdown, check non-blank multi-color pixels, and reject
                       visible relay faults during readback. Readback shares
                       the GPU worker; keep it out of active timing/soak runs
                       (implies --gui-dvm-surfaces; refused with --physical-gpu)
  --chrome-web-probe   boot Chrome (`chrome.desktop`) with DVM networking and
                       writable storage. Default RustOS RAM is 4096 MiB here
                       and in kvm-run (override: KVM_RUSTOS_MEMORY_MIB). Require
                       real committed Chrome pixels and no browser exit through
                       the hold (30 s by default). No host screendump: virgl
                       scanouts leave QEMU no surface
  --gpu-render-selftest
                       run the DVM's raw virtio-gpu 3D self-test (virgl clear,
                       exact fence, host readback) over the render-node ioctl
                       surface a Mesa virgl winsys uses; virtual DVM only
  --dvm-gpu-rpc
                       attach the fifth fixed ivshmem channel (RSDVMGR1, 64 MiB)
                       between RustOS and the DVM virgl render worker and
                       require the worker to bind it and advertise virgl
                       capsets, and a RustOS session program to render a fenced
                       virgl clear through /dev/dri/renderD128 and read the
                       host pixels back; offline virtual DVM only, no recovery
  --mesa-virgl-probe
                       with --dvm-gpu-rpc, also load the private LLVM-free virgl
                       Mesa bundle (apps/mesavirgl, built by
                       tools/agent/build-mesa-virgl.py) in the probe and render
                       a shader-drawn triangle through EGL/GLES2 on the render
                       node; GL_RENDERER must name virgl
  --gpu-pool-probe
                       A0v GPU pool-window lifecycle test (contract: chrome-gpu-a0v-pool-window in docs/ai):
                       a host tmpfs file is mapped by RustOS as a virtio-pmem
                       window and by the DVM as its NUMA node 1 memory zone
                       (kernel arguments rustos_gpu_pool_window/_bytes), and
                       `apps/gpupoolprobe` drives GEM_CREATE/GEM_MMAP/GEM_CLOSE
                       through phases P1..P7 (bidirectional content and
                       ping-pong, allocation steering, close while mapped,
                       exit with a live mapping, fork non-inheritance, forced
                       revoke on a worker restart, forged extent reports). Needs
                       the pool-simulator DVM image (build the DVM with
                       RUSTOS_DVM_GPU_POOL_SIM=1); the run requires the DVM's
                       header to attest that image and the exact window. Implies
                       --dvm-gpu-rpc without the virgl probes; not combinable
                       with the other GPU probes, --launch-desktop, physical
                       hardware or --recovery-probe. Virtual lane: proves
                       neither GPU coherence nor IOMMU isolation
  --gpu-pool-mib <n>   override pool size (even MiB in 16..=4096; default:
                       50% of min(RustOS, DVM) RAM clamped to 512..=2048 MiB,
                       DVM 3 GiB display ceiling, and half of free tmpfs)
  --chrome-gpu-launch-probe
                       test Chrome without --disable-gpu on an offline VM. Needs
                       --os-disk PATH whose C: already holds /partitions/C/apps/chrome
                       (installed by hand; xtask never writes C: or D:). Implies --dvm-gpu-rpc; require fenced WebGL2 draw
                       and exact virgl readback, an external GPU draw, and
                       the WebGL canvas on DVM scanout. Never edits Chrome's
                       installed entry.
  --chrome-4k-probe <webm>
                       play a local 3840x2160 fixture (>=11 s, <=128 MiB) in
                       that offline Chrome profile; report an 8 s playback
                       window, browser drops, decode latency, buffer health
                       and real compositor evidence. No live scanout capture.
  --chrome-video-threads <1..=16>
                       compare a fixed software decoder worker count in
                       --chrome-4k-probe only (default: Chrome auto).
  --smp-iteration      require framed, checksummed per-CPU scheduler lifecycle
                       evidence; restricted to a bounded 30-second KVM smoke
  --smp-ring3-qualification
                       with --smp-iteration, inject a private KVM-only Ring3
                       workload contract and require one pinned ready/start/
                       finish proof from every requested CPU (1, 2, 4, or 8);
                       requires --smp-evidence-cohort
  --smp-evidence-cohort <32-lowercase-hex>
                       bind one 1/2/4/8 Ring3 qualification matrix to an
                       explicit path-safe cohort; the runner archives unique
                       JSON, checksum, debugcon, DVM serial, and contract
                       artifacts without replacing an earlier run
  --gui-dvm-surfaces   enable the V3 GUI-DVM control/pixel backing and private
                       three-slot GPU atlas transport, plus the production DVM
                       block provider needed by the visible desktop; no
                       standalone legacy surface or native-GPU path is accepted
  --dvm-network-shmem  attach the bounded RustOS↔DVM Ethernet ring; RustOS keeps
                       no native virtio-net device in this topology
  --dvm-block-shmem    attach the OS disk (a private per-run GPT image,
                       512-byte blocks, queued) to Linux DVM as its only storage
                       controller, and the fixed RustOS↔DVM block ring; the DVM
                       machine carries no implicit AHCI controller and RustOS
                       receives no native storage controller. Enabled by default
                       for `kvm-smoke` (with writable `C:` populated from
                       `build/data-image` unless qualification/recovery/fault
                       modes force read-only)
  --storage-dvm-only   run the independent storage-DVM acceptance gate: require
                       boot, both block peers, first completion, and storage
                       readiness without depending on UI, input, network, or
                       GPU readiness markers
  --writable-storage   give the OS disk a writable FAT32 C: partition (/partitions/C),
                       as the same virtio-blk device with a writable backing;
                       enabled by default for `kvm-smoke` (the ephemeral per-run
                       disk is recreated each run unless --os-disk is used)
  --os-disk <path>     keep the OS disk in this image across boots (implies
                       --writable-storage): its hidden system partition is
                       rewritten from the fresh build and managed C: apps are
                       synced while user files and installed apps on C: and
                       partition identities are kept. A missing file is created;
                       an older single-disk image or any other file is refused
  --disk <path>        attach one more whole disk after the OS disk, repeatable up
                       to seven times (implies --writable-storage). Each
                       partition on it gets a drive letter that stays with the
                       partition (GPT partition GUID) across boots. A missing
                       file is created as a sparse 1 GiB GPT disk with one
                       FAT32 partition
  --storage-dvm-expect-flush-fault
                       with --storage-dvm-only and exactly block.flush=fail,
                       require a pre-publication DeviceFault and reject any
                       media-barrier success marker
  --physical-gpu <BDF> non-commercial lab mode: attach one already-bound GPU
                       from the sealed physical-GPU profile registry through
                       IOMMUFD instead of virtio-GPU; never binds, unbinds, or
                       resets the device
  --physical-usb <BDF> non-commercial lab mode: attach one already-bound xHCI
                       controller (sole IOMMU-group member, bound to vfio-pci)
                       to the DVM through IOMMUFD and omit the virtual DVM
                       keyboard and pointer, so the DVM agent relays a physical
                       USB keyboard and pointer. It has no sealed profile and
                       never binds, unbinds, or resets the controller
  --gpu-firmware <path>
                       profile-specific owner-private firmware table. The
                       currently certified AMD profile requires a relocated
                       VFCT produced by rustos-hostd prepare-amd-vfct
  --repeat <count>     boot this exact topology 1..=64 times and report the
                       pass rate, naming each failed run's panic line and
                       archived debugcon log. A defect that appears in one boot
                       of six is a rate, and a single run cannot measure it
  --no-build           boot the image already on disk instead of refreshing it.
  --no-auto-verify     skip the unsealed-formal-profile check of a multi-vCPU
                       boot (interactive runs only warn; --smp-iteration and
                       --smp-ring3-qualification seal or refuse otherwise).
                       This lane rebuilds by default: a stale image silently
                       answers questions about code that is no longer in the tree
  --dry-run            validate inputs and prepare KVM log paths without launching QEMU
  -h, --help           show this help

Option values cannot start with --; prefix such paths with ./.
KVM_DVM_MEMORY_MIB sets Linux DVM RAM in both kvm-smoke and kvm-run.
Defaults: 1024 MiB for the base DVM, 2048 MiB with app GPU RPC. Bounds are
1024..=3072 MiB with display (fixed pixel aperture) or 1024..=32768 without.
The GPU-pool simulator keeps 1024 MiB node-0 RAM; --gpu-pool-mib sizes its pool.

The default proof requires RustOS to reach init handoff and the L0-style host
broker to complete an authenticated Linux-DVM health/inventory/input-stream
handshake. A real key requires a physical input source assigned to the DVM;
the default smoke command does not fabricate one. `--exercise-input` is an
explicit KVM-only self-test: its Linux agent writes a bounded uinput device,
then consumes it through its ordinary evdev relay. It never opens QMP or a
host-to-DVM input injection endpoint.
"
    );
}
