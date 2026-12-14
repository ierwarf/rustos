# Application GPU acceleration on real hardware

> **Current implementation decision:** follow [Chrome GPU rollout plan](chrome-gpu-rollout-plan.md)
> for staging, opt-in policy, and the native-context/Venus backing gate. The
> revision-3 text below is prior design and local evidence. Its default-shared,
> mandatory zero-copy, and automatic fallback proposals are not release criteria.

Status: **revision-3 design and partial implementation** (2026-12-11).
Revision 1 was Chrome-only and virgl-first; revision 2 generalized it but still
assumed the virtual lane. This revision starts from the real machine and from
published reference designs, and **supersedes** the earlier choice of virgl as
the first protocol (see "Protocol choice"). The file name predates the
rewrite. Local evidence is source and docs read on 2026-12-11. External claims
are cited at the end and were **not** re-verified against the pinned versions.
No boot, app run or measurement backs any performance or safety claim here.
Read `abi/app-dmabuf.md`, `abi/driver-domain.md` (GPU composition),
`infra/kvm.md` and `physical-gpu-status.md` first.

## Goal

An application is installed and runs with GPU acceleration without per-app
GPU configuration: Linux ELF apps using OpenGL/GLES/Vulkan (Chrome, Firefox,
Qt/GTK, SDL games) and Windows PE apps through Wine (DXVK, vkd3d-proton). The
design must rest on existing, specified interfaces instead of a RustOS-private
GPU ABI, and must state its residual risk.

Non-goals: video decode/encode, OpenCL/ROCm, SR-IOV partitioning (not assumed
available on this iGPU), Xwayland, any physical-GPU performance or reset claim
before the gates below pass.

## The real machine (what the design must fit)

From the repo and recorded hardware notes: laptop GA403UM. The L0 is host
Linux with KVM and `rustos-hostd`; RustOS and the Linux driver domains (DVMs)
are guests (the recorded VMM is Cloud Hypervisor, with QEMU still used by the
physical supervisor in `infra/kvm.md`; confirm which launches the display DVM).
Hardware: AMD iGPU `65:00.0` (`1002:1900`, the registered physical profile,
bound to `vfio-pci` for the display DVM) and an NVIDIA RTX 5060 at `01:00.0`
(not part of any current profile; `rustos-dvm-nvidia-open` is KMS-only with no
userspace stack and a non-redistributable firmware gate).

Constraints this imposes:

1. **The GPU is already owned.** The display DVM holds DRM master, EGL and KMS
   on the iGPU. App rendering shares that device with the compositor.
2. **Recovery is the central risk.** The physical lane is *resetless*: one
   launch per cold host boot, and a retry in the same boot is dirty-device
   evidence (`physical-gpu-status.md`). A hung app context that escalates to a
   full GPU reset may leave this machine without a display until host reboot.
3. **The DVM is small.** The physical supervisor uses a fixed 2 GiB guest
   profile (`infra/kvm.md`). An iGPU allocates GTT from system memory; app GPU
   memory competes with that profile.
4. **The shared window is small.** The RustOS<->DVM app aperture is 512 MiB, 64
   MiB per buffer, 128 MiB per holder, one outstanding BAR2 allocation
   (`abi/app-dmabuf.md`). It has never been booted.
5. **DVM kernel is 6.12.94**, below the floor some virtualization features
   state (6.13/6.14, sources disagree).
6. **Today's Windows path has no GPU.** Wine is configured
   `--without-vulkan --without-opengl` (`tools/xtask/src/build/mod.rs:1135-1150`)
   and `dlfcn.h` is stubbed.

## What the reference designs teach

| Reference | What it does | Adopt | Reject |
| --- | --- | --- | --- |
| **Qubes OS** | Default: no GPU in app domains; GUI domain composites shared-memory buffers. GPU sharing is a long-open **opt-in** project (virtio-gpu native contexts, issue #8552) with per-VM admin control, notification and quarantine when a VM crashes the GPU, disabling unneeded context types, validated display path. Maintainers state a sharing backend cannot be proven safe. | Opt-in **trust tiers** with an admin policy API; crash notification; quarantine of a context that crashes the GPU; allow-list of enabled context types; minimal-privilege host-side process. | Silent default-on sharing for every app; a privileged host renderer (their dom0 role). |
| **Fuchsia Magma** | Vendor client driver runs in the app; a small privileged system driver owns the hardware. A *connection* is the isolation boundary; a driver error kills the connection and the client sees device-lost. Contexts are scheduled by priority/time slice; semaphores are the sync primitive. | Connection = isolation unit = our context/worker. Device-lost on worker death. Priority scheduling per context. | Writing our own GPU system driver: not feasible for amdgpu; RustOS reuses the Linux driver in the DVM by design. |
| **Genode GPU multiplexer** | ~10 KLOC multiplexer; **per-process GPU page tables and hardware contexts are the GPU analogue of CPU memory protection**; buffers are allocated by the multiplexer and charged to the client; Mesa ported with little change. | The isolation primitive (per-client GPU VM + context) and **charging GPU memory to the client**. | A bespoke session ABI per vendor. |
| **ChromeOS crosvm / Collabora virglrenderer** | virtio-gpu with capsets: virgl (GL forwarding), Venus (Vulkan forwarding, runs in an isolated host process), DRM native context (kernel-UAPI level, near-native, needs a per-driver guest/host part). | **Reuse the virtio-gpu guest ABI and capsets** so unmodified distro Mesa drivers work. | virgl as the performance path (single decode thread serializes all GL apps; not process-isolated). |
| **Wayland dmabuf-feedback / explicit sync** | `linux-dmabuf` v4 describes a main device and ordered format/modifier tranches; `linux-drm-syncobj-v1` is the explicit-sync contract Mesa's Vulkan WSI uses. | Implement both in uiserver as the buffer negotiation, not a private hint. | Implicit-sync assumptions. |

Honest status of the nearest reference: Qubes' own GPU-sharing work is still
open and "waiting for upstream" (blocked on its hypervisor memory model, with
the GPU-crash-recovery sub-issues unresolved). **No project in this list has a
finished answer to hostile-context GPU hangs.** This design therefore treats
containment as a gate to prove, not a property to assume.

## Protocol choice (the narrow waist)

Use the **virtio-gpu guest ABI and capsets** as the application-facing contract
instead of inventing one, with RustOS playing the guest kernel and the DVM
playing the device:

- Apps see `/dev/dri/renderD128` with the `DRM_IOCTL_VIRTGPU_*` UAPI
  (`GETPARAM`, `GET_CAPS`, `CONTEXT_INIT`, `RESOURCE_CREATE_BLOB`, `MAP`,
  `EXECBUFFER`, `WAIT`, PRIME). Unmodified Mesa (staged Mesa 25.2.8 already
  contains the virtio drivers) selects a capset from what the node advertises.
- The wire between `gpud` and the DVM carries virtio-gpu command semantics
  (context create/destroy with capset id, blob resources, `submit_3d` as opaque
  bytes, fences with ring index). The DVM side is a thin virtio-gpu **device**
  built on virglrenderer's public API, as QEMU and crosvm do.

Capset preference, chosen per context from what the DVM backend advertises:

1. **DRM native context (`amdgpu`)**: guest runs real RADV/radeonsi, host only
   proxies kernel-UAPI work. Best performance, and it is what DXVK needs
   (RADV >= 25.0 per DXVK docs). Floor unknown: sources say host kernel 6.13 or
   6.14 and virglrenderer >= 1.1.0; the Mesa side is merged in 25.0. Its
   main cost is mapping GPU memory into the guest. **Spike required** (below).
2. **Venus**: vendor-neutral Vulkan forwarding, runs in an isolated render
   worker, needs host Vulkan 1.1 + dmabuf/modifier extensions (not available on
   pre-GFX9 AMD). The only choice for NVIDIA's proprietary driver (with
   reported open issues) and the fallback if the kernel floor is not met. GL via
   Zink-on-Venus is possible but reported slow/buggy in places.
3. **virgl**: legacy GL only for hardware without Vulkan. Not a target on
   `1002:1900`; kept out of the first implementation.

Only the capsets in use are enabled (Qubes: disable unneeded context types).

## Architecture

```
App (Linux ELF; or Wine/PE with winevulkan + Wayland driver)
  unmodified Mesa / Vulkan loader / libdrm / libgbm / libEGL
  /dev/dri/renderD128 (virtgpu UAPI)
        |
Ring0 compat (mechanism): devmgrd-policy device handle, bounded ioctl copy,
   blob mmap (DeviceShared), sync_file fd, DeviceBuffer write-fence
        |
Ring3 `gpud` (policy): trust tier, contexts, quotas, fence timeline,
   priority class, strike/quarantine, restart epoch, admin API
        |  driver-domain-protocol::gpu_render (virtio-gpu semantics)
DVM: one unprivileged render worker per context (own DRM render fd => own
   amdgpu VM; seccomp; no network; render node only, no KMS/master)
        |
amdgpu on the iGPU, shared with the display relay (unchanged compositor path)
```

- Ring0 holds mechanism only. No GL/Vulkan/PM4 parsing there.
- `gpud` is the policy owner. devmgrd decides who may open the node; `gpud`
  decides what an open context may do and how it is charged.
- Workers are our own per-context processes, so isolation does not depend on
  virglrenderer's process model (only Venus is process-isolated there).
- Host-side privilege is minimal, following the Qubes device-process list: the
  render node, the transport to `gpud`, nothing else. Compositor and KMS
  capabilities stay in the display relay; the worker cannot reach them.
- Backends stay vendor-neutral transport plus a sealed per-vendor profile; the
  physical AMD profile gets a new worker entry only with its own evidence gates.

## What RustOS implements and what it reuses

We implement **no** GL, Vulkan or GPU driver and **no** per-vendor path.

| Layer | Source | Ours? |
| --- | --- | --- |
| App-side GL/Vulkan/EGL/GBM, shader compilers (Mesa virgl, Venus, native-context winsys) | unmodified distro Mesa | no |
| Render-node ioctl contract `DRM_IOCTL_VIRTGPU_*`, `sync_file`, PRIME, `/sys` nodes | Linux UAPI | **emulate** in compat |
| Admission, budgets, strikes, fence/ticket custody | new | **yes** (`libs/gpu-policy`, `gpud`) |
| Control-plane records | virtio-gpu semantics | **yes** (`driver-domain-protocol::gpu_context`) |
| DVM renderer (virglrenderer: Venus render server, native-context renderers) and DVM Mesa/amdgpu | upstream | no; **glue**: one worker per context |
| Vendor differences | DVM image contents, capset the provider advertises, sealed backend registry entry + evidence gates | config, not code paths |

virtio-gpu in the virtual lane is just another DVM Vulkan/GL driver under the
same worker; AMD native context needs a per-driver host/guest pair, which
virglrenderer and Mesa provide (Intel native context is reported merged
upstream; unverified here).

## Shared tier structure

Control plane through `gpud`, data plane around it:

- **Control (`gpud`):** open admission, context create/destroy, resource
  charge, ticket minting, strikes, epoch. Low rate.
- **Data (kernel -> DVM ring):** submit payload and resource-id list are copied
  by the kernel from the client into a DVM data slot after `gpud` admitted the
  ticket. `gpud` sees only the envelope. Completion returns as an IRQ-driven
  provider record, which advances the kernel fence timeline. The existing
  single-outstanding BAR2 mailbox (`QUEUE = 4`, one pending allocation) **cannot**
  carry this; it stays for aperture-range custody only, and a multi-slot ring
  (pattern: `dvm_block` tickets) is new.
- **Resource kinds:** GPU-private (DVM only, charged to the Job), CPU-visible
  blob and surface (aperture-backed, charged twice: GPU and visible). Only the
  last two consume the 512 MiB aperture.
- **Identity:** the kernel stamps pid + generation on every request; `gpud`
  never trusts a client-claimed id. Context identity is
  `(provider_generation, context_id, context_epoch)`; a completion that does
  not match it exactly is dropped as stale.

Lifecycle: exec (Job grant) -> open via devmgrd (`OP_OPEN`, `IOCTL_AUTHORIZE`
cached per handle) -> `CONTEXT_INIT` -> resources -> submit/complete ->
presentation -> handle close or process exit (`owner_exited`) -> `CtxDestroy`,
worker killed, ranges scrubbed after the teardown epoch.

Failure matrix: app crash (context destroyed, nobody else affected); worker
crash (`CtxLost`, device-lost, no strike unless hang/fault); hang (soft recovery,
queue/VMID reset, full reset = DVM epoch); strike limit (tier revoked, live
contexts revoked, notification); `gpud` restart (all contexts device-lost,
kernel revokes old-epoch handles); DVM restart (provider reset, not the
application's fault, no strike); uiserver restart (surfaces survive).

## Implementation status (2026-12-11)

Done and host-tested:

- `libs/driver-domain-protocol/src/gpu_context.rs`: fixed 128-byte canonical
  records for provider info, context create/destroy, resource create/destroy,
  submit, fence completion and context loss. Only the DRM and Venus capsets are
  admissible and the compositor priority class is unrepresentable. Registered in
  `abi_registry_tests`.
- `libs/gpu-policy`: the `shared` policy state machine (grants, tiers, charges,
  ticket/slot custody, token-bucket rate, strikes and quarantine, provider
  epochs, software-provider refusal in production) with an invariant checker
  and a randomized operation-mix test.

Not done (each is disconnected from the above): the `gpud` service and its
broker syscall, the multi-slot DVM ring and its hypervisor/ivshmem
configuration, the kernel device-node/ioctl/sync_file/blob-mapping mechanisms,
the DVM worker and image changes (virglrenderer, Vulkan driver, possible kernel
bump), uiserver dmabuf v4/explicit sync, DeviceBuffer write-fence, Wine Vulkan,
Mesa/runtime staging, loaderd Job grant class, formal models for the new
custody, and every S0 spike. Nothing here is booted or measured.

## Trust tiers (Qubes' lesson, adapted to "install and run")

| Tier | Meaning | Default for |
| --- | --- | --- |
| `none` | No render node; apps use Mesa software rendering in-process | untrusted, unsigned, or explicitly restricted apps |
| `shared` | Accelerated through `gpud`, per-context isolation, budgets, strike policy | installed signed apps (recommended default) |
| `dedicated` | A whole GPU assigned to one domain (e.g. the NVIDIA dGPU in its own render DVM) | later, opt-in |

Installation needs no GPU stanza: the loaderd Job grant gives `shared` by
default like it derives thread budgets today; a manifest may only **restrict**
(`gpu = "none"`) or request a larger budget. An admin policy API (Qubes
#8962-style) can change a package's tier. This is the one place the design
trades safety for the "just works" goal, so it is a user decision (below).
Residual risk of `shared`: the GPU, its firmware and amdgpu's VM isolation are
trusted to separate apps; this is the same trust a Linux desktop places in a
render node and is **not** a hardware-verified boundary.

## Failure containment (must be proven on this laptop)

amdgpu reset is graded in upstream work: soft recovery of a job, per-queue or
VMID reset on GC10+ (with "enforce isolation" so a reset affects one process),
and full-GPU reset as the fallback. Which rungs work for `1002:1900` under VFIO
is **unknown**.

Policy:

- A context that times out is killed with its worker; the client sees device
  lost, never a synthesized fence completion.
- **Strikes:** a context (and then its package) that triggers a hang or fault
  loses `shared` until re-allowed by the admin API, with a user notification
  (Qubes #8963/#8982 intent).
- If recovery needs a full GPU reset, that is an **epoch reset** of the DVM:
  the display relay already re-primes after provider loss, all contexts get
  device-lost. Because the physical lane is resetless, full reset is treated as
  "may not recover" until the gate proves otherwise.
- The compositor outranks every app: apps use lower context priority. Whether a
  non-privileged worker may set amdgpu context priority is unverified.

## Memory

- GPU memory is charged to the client's Job (new class beside
  `kmem_charge::Class::DeviceBuffer`), reported honestly to apps through
  `VK_EXT_memory_budget`/GL queries (DXVK uses it), and bounded by the DVM RAM
  profile. The 2 GiB DVM profile almost certainly needs raising for games; this
  is a measurement and a decision, not an assumption.
- **Zero copy is required on real hardware, not optional.** Stage-1 presents
  through the existing aperture (GPU write to pmem, then uiserver CPU copy); that
  is acceptable for bring-up only. The target is a kernel-minted opaque
  **surface token** the compositor resolves inside the DVM to the worker's
  buffer (no fd or address crosses), enabling direct scanout of an opaque
  full-screen surface. It needs a versioned descriptor extension, a relaxed
  single-source rule, and a Loom/Shuttle custody witness.
- **Ordering:** a bare dma-buf has no implicit fence. Add a kernel-owned
  write-fence generation on `DeviceBuffer` (the dma-resv analogue) set by `gpud`
  and cleared by the worker's completion; uiserver's snapshot waits on it.
  Explicit-sync clients map `wp_linux_drm_syncobj_v1` points onto the same
  timeline.

## Compatibility contract (what makes "install and run" true)

1. `renderD128` only (no `card*`, no master). `/sys/dev/char/226:128/device/*`
   and `/sys/class/drm/*` as an explicit read-only node set for libdrm/Mesa.
2. One shared, staged graphics runtime: libdrm, libgbm, glvnd EGL/GL/GLES,
   Mesa DRI + Vulkan drivers (virtio/native-context winsys, ICD json),
   Vulkan loader, `libwayland-egl`. Not staged today: the Mesa Vulkan drivers
   and `libwayland-egl`. `runtimed` pins the environment.
3. uiserver Wayland globals: `zwp_linux_dmabuf_v1` v4 (main device + tranches),
   `wp_linux_drm_syncobj_v1`, existing viewporter/scale protocols. Mesa WSI's
   exact minimum is unverified; probe first.
4. Apps with bundled Mesa (Flatpak/Steam-style runtimes) must find the same
   capsets; the contract is the node + capset set, not the distro package.
5. Chrome: only its GPU process opens the node; renderers never do (its own
   architecture), so the browser tier decision is one process, not many.
6. Windows: Wine rebuilt with Vulkan and the Wayland driver's Vulkan/EGL
   backends. A PE process must load Linux ELF libraries (libvulkan, libEGL);
   that mechanism does not exist (stubbed `dlfcn`) and is its own work item
   across loaderd/winsrvd/the Wine tree.

## Hybrid GPU (this laptop's second GPU)

Treat the RTX 5060 as a `dedicated`-tier **render domain**, the Qubes
passthrough model: a separate DVM owns it, apps render there, and finished
surfaces reach the display DVM as imported buffers, with dmabuf-feedback
tranches telling clients which device to allocate for. Blocked by the NVIDIA
userspace/licensing gate; out of the first scope and kept as an extension, not
a design driver.

## Staged plan with real-hardware gates

| Stage | Work | Exit evidence |
| --- | --- | --- |
| S0 spikes (no product code) | (a) read Mesa `amdgpu_virtio` + virglrenderer amdgpu renderer for the exact kernel UAPI floor and memory-mapping needs; (b) **hang-injection on the physical iGPU under VFIO** to learn which recovery rungs work; (c) measure iGPU GTT/UMA use against the 2 GiB DVM profile; (d) Chrome software GPU process (`--disable-gpu` removed, SwiftShader) and the W^X question | written findings; decision on capset order and DVM kernel |
| S1 | Boot the existing app-dmabuf probe on the supervisor lane | `--app-dmabuf-probe` markers 1-9; real-hardware run per lab rules |
| S2 | `gpud`, `gpu_render`, virtgpu UAPI subset, sysfs nodes, write-fence, worker with chosen capset | `gpuprobe-gl` / `gpuprobe-vk` render and present on the physical iGPU |
| S3 | Containment: worker kill, strike/quarantine, epoch reset, compositor-starvation test | compositor keeps its target under a hostile context; defined device-lost |
| S4 | Chrome, then a native Vulkan app | `chrome://gpu` shows hardware GL/Vulkan; stable frame hash |
| S5 | Wine with Vulkan, ELF loading, DXVK | D3D11 triangle renders |
| S6 | Surface-token zero copy | formal/Loom witnesses, then measured FPS on hardware |
| S7 | Budgets, DVM memory profile, admin API | game-like workload within budget; policy change takes effect |

A software worker backend (llvmpipe/lavapipe) is allowed **only** as a
test-profile lane for the functional parts of S2-S3 so development is not gated
on the one-launch-per-boot lab lane; its output is never reported as GPU
evidence and it is never a silent production fallback.

## S0 findings (2026-12-11)

Evidence is local source, the local Mesa 26.1.2 tarball
(`driver-domains/linux/out/dl/mesa3d`), read-only host sysfs and one KVM run.
Nothing was run on the physical GPU.

**(a) Native-context protocol and memory model** (Mesa
`src/amd/common/virtio`, `src/virtio/vdrm`):

- The guest proxies the amdgpu UAPI as ccmds: `QUERY_INFO`, `GEM_NEW`,
  `BO_VA_OP`, `CS_SUBMIT` (up to 128 chunks), `SET_METADATA`, `BO_QUERY_INFO`,
  `CREATE_CTX`, `RESERVE_VMID`, `SET_PSTATE`, `CS_QUERY_FENCE_STATUS`. The host
  renderer therefore executes real amdgpu ioctls on the context's own DRM fd.
- The vdrm layer asks for **64 rings** (ring 0 = CPU jobs, then one per hardware
  queue) and one amdgpu context per `drm_file`. The first protocol revision capped
  rings at 8; that would have broken native context and is fixed
  (`DVM_GPU_CTX_MAX_RINGS = 64`).
- **Blocking finding:** the winsys allocates both its host->guest shared page
  (blob id 0: async-error counter and GTT/VRAM heap usage, which feeds the
  application's memory budget) and every CPU-mappable BO as `BLOB_MEM_HOST3D`
  resources that the guest `mmap`s. Stock virglrenderer/QEMU satisfy this by
  mapping host memory into the guest physical space. RustOS and the DVM share only
  the fixed aperture, and the DVM cannot hand RustOS its own GTT or VRAM pages.
  So CPU-mappable blobs must be **aperture-backed, offset chosen by the DVM
  allocator, and imported into amdgpu through the existing dma-buf exporter**.
  That is a downstream change to the amdgpu renderer's blob path, not
  configuration. On a UMA iGPU the GPU reads that memory like GTT, so the cost is
  acceptable here; it would not be for a discrete GPU. The shared page's heap
  numbers must come from `gpud`'s Job charges, not from raw device totals.
- The 6.13/6.14 kernel floor in the QEMU table is tied to the host-blob feature
  (KVM mapping of host memory). Our topology does not use that mapping, so the
  floor probably does **not** bind the DVM kernel. The Mesa MR and virglrenderer
  pages could not be read (access challenge), so amdgpu UAPI prerequisites for a
  6.12 DVM kernel remain unverified. **Recommendation: do not bump the DVM
  kernel on this evidence.**
- Buildroot 2026.05 has no `virglrenderer` package (needs an external package) and
  ships Mesa 26.1.2 for the DVM while apps stage noble Mesa 25.2.8: the capset
  protocol must tolerate that skew, which is unverified.

**(c) Memory facts.** The iGPU is HawkPoint1 `1002:1900`, GC 11.0.1 (GC10+, so
the upstream per-queue/VMID reset work applies in principle). On the host it
reports 512 MiB VRAM (BIOS carve-out) and 16 GiB GTT out of 31 GiB RAM. Inside a
2 GiB DVM the GTT is bounded by the DVM's RAM and shared with the display relay
(three 35 MB atlas slots and three scanout buffers). **Recommendation: raise the
physical DVM profile to 4 GiB** before any app workload; a larger BIOS UMA
carve-out is a user setting.

**(d) Chrome with SwiftShader (KVM smoke, 4 vCPUs, 120 s hold, boot passed).**
With `--disable-gpu` replaced by `--use-gl=angle --use-angle=swiftshader
--enable-unsafe-swiftshader --ignore-gpu-blocklist`, Chrome's GPU process starts
and dies on arrival (`exit_code=4`) three times in about 0.6 s, after which the
browser keeps running. The kernel logs `linux-user-fault` in the GPU process
followed by `pager-user-fault-vma-rejected` with reason `Stale` (no live VMA) for
a write at `0xc408600000`, then process termination. Expected warnings also
appeared (no DRM render node, no VA-API device). The first fault is in a non-main
thread; a mapping the process expects is missing. Cause not isolated: candidates
are the SwiftShader/Reactor JIT mapping path (M9) and a missing mremap/mapping
semantic. Software GPU rendering therefore does **not** work yet; it is a
prerequisite bug to fix before hardware GPU work, because the same GPU process
runs on top of the hardware path.

**(b) Hang injection: not run.** It needs the physical lane's one launch per cold
boot, a deliberately hanging shader submitted through the DVM, and observation of
which recovery rung (soft recovery, queue or VMID reset, full reset) the
iGPU under VFIO takes. Do it only with the user present at the machine; do not
inject faults into the host's own display GPU.

## Decisions that belong to the user

1. **Default tier:** `shared` for all installed signed apps (recommended, "just
   works") versus opt-in (Qubes-like, safer).
2. **DVM kernel:** (answered, permitted) the S0 evidence says do not bump yet.
3. **DVM RAM profile:** (answered, permitted) raise the fixed 2 GiB profile to 4 GiB.
4. **dGPU:** pursue the NVIDIA render-domain now, or defer.

## Risks and unknowns

- Hostile-context hang recovery on this device (S0(b)); the whole `shared` tier
  depends on it.
- Native-context kernel floor and guest memory-mapping cost (the reference
  names it the main vDRM bottleneck); aperture size may force redesign.
- Wine ELF-library loading and Wine's Vulkan on the Wayland driver in this tree.
- Chrome 157's treatment of this device in its blocklist.
- Process-per-context cost and thread/process budgets inside the DVM.
- Mesa WSI minimum protocol set (dmabuf v3 vs v4).

## External sources (not re-verified against pinned versions)

- Qubes opt-in GPU via native contexts (issue #8552): https://github.com/QubesOS/qubes-issues/issues/8552
- Qubes GPU security discussion: https://groups.google.com/g/qubes-devel/c/MeLYpHyLRHQ
- Qubes GUI domain: https://groups.google.com/g/qubes-devel/c/dFDybDBy2j4/m/3BakBLg_BAAJ
- Fuchsia Magma design: https://fuchsia.dev/fuchsia-src/concepts/graphics/magma/design
- Genode GPU multiplexing (FOSDEM 2018): https://archive.fosdem.org/2018/schedule/event/microkernel_genode_gpu_multiplexing/
- Genode Intel GPU multiplexer summary: https://www.osnews.com/story/29988/genode-1708-supports-intel-gen-8-gpus/
- virglrenderer context types: https://www.collabora.com/news-and-blog/blog/2025/01/15/the-state-of-gfx-virtualization-using-virglrenderer/
- Venus requirements: https://docs.mesa3d.org/drivers/venus
- QEMU virtio-gpu capsets and native-context table: https://www.qemu.org/docs/master/system/devices/virtio/virtio-gpu.html
- amdgpu native context merge: https://phoronix.com/news/AMDGPU-VirtIO-Native-Mesa-25.0 and https://gitlab.freedesktop.org/mesa/mesa/-/merge_requests/21658
- amdgpu reset improvements: https://lists.freedesktop.org/archives/amd-gfx/2025-May/125203.html
- Wayland linux-dmabuf feedback: https://www.phoronix.com/news/Wayland-Protocols-1.24
- Mesa Vulkan Wayland explicit sync: https://phoronix.com/news/Mesa-24.1-Vulkan-Wayland-Exp
- DXVK driver requirements: https://github.com/doitsujin/dxvk/wiki/Driver-support
- Wine Wayland Vulkan: https://www.collabora.com/news-and-blog/news-and-events/wine-on-wayland-meets-vulkan-multi-monitor-support-more.html
