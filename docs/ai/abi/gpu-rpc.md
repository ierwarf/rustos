# GPU render RPC (`RSDVMGR1`)

Status: the transport, the DVM render worker, the Ring0 ring mechanism and the
compat render node `/dev/dri/renderD128` exist. The node emulates the Mesa virgl
winsys ioctl set (VERSION, GETPARAM, GET_CAPS including `DRM_CAP_PRIME`,
CONTEXT_INIT, RESOURCE_CREATE/INFO, MAP + `mmap`, TRANSFER_TO/FROM_HOST,
EXECBUFFER with an out-fence fd, WAIT, PRIME_HANDLE_TO_FD/PRIME_FD_TO_HANDLE,
GEM_CLOSE) in `kernel/compat/src/user/sysops/virtgpu_render.rs`. Zero-copy
external virgl DMA-BUF layers (`KernelHandle::VirtgpuPrime` capability fds
imported via `zwp_linux_dmabuf_v1` and sampled as `EGLImage` textures by
`rustos-dvm-display` over `/run/rustos-dvm/gpu-rpc-prime.sock`) have been
verified at scanout in the offline WebGL2 probe and in a stock 16-vCPU KVM
Chrome launch. Sustained fullscreen playback throughput and reliability
remain unqualified. Sandboxed Chrome worker separation
(`--no-sandbox` remains) is not implemented. See
[rollout plan](../chrome-gpu-rollout-plan.md) and
[G0 evidence](../chrome-gpu-g0-evidence.md).

## Purpose

An unmodified Mesa virgl winsys talks to a Linux virtio-gpu render node
(`DRM_IOCTL_VIRTGPU_*`). The only real virtio-gpu lives in the Linux driver
domain, so RustOS forwards that ioctl surface, one operation at a time, to a
render worker in the DVM that replays it on a real render fd. Nothing here is
an application ABI; the aperture is private to Ring0 and the worker.

## Ownership

| Piece | Owner | Files |
|-------|-------|-------|
| Wire format, per-op words, validation | protocol crate | `libs/driver-domain-protocol/src/gpu_rpc.rs` |
| Ring/slot/ticket/fence mechanism, install | Ring0 | `kernel/io-manager/src/io/dvm_gpu_rpc.rs` |
| Fixed-header MSI-X adapter (maps BAR2 write-back) | DVM kernel module | `rustos_dvm_gpu_rpc_uio.c` |
| Render fds, ioctl replay, fence watcher | DVM worker | `rustos-dvm-gpu-rpc.c` |
| Aperture creation, doorbell broker, peer order | xtask | `tools/xtask/src/kvm/{layout,guest,options}.rs` |
| Who may open a render node, rights vs quotas | Ring3 policy (`devmgrd` + `gpu-policy`) | `DEVMGRD_RENDER_OP_OPEN_ADMIT`/`CLOSE_RELEASE`, `render_policy.rs`, `render_node_rights` |

The C copies of every constant are checked against the crate by
`xtask build` (`validate_dvm_gpu_rpc_contract`).

## Transport

* 64 MiB ivshmem BAR2, one MSI-X vector each way (RustOS = peer 0, DVM = peer 1),
  mapped write-back on both sides. Header 4 KiB, request ring and completion ring
  of 64 x 128-byte records, then 48 x 1 MiB heap slots at 64 KiB.
* RustOS writes the request ring, its producer cursor, the completion consumer
  cursor, `CMP_DOORBELL_SUPPRESSED` (header offset `0x2c0`, `u32`), and
  `RUSTOS_READY`. The DVM writes the completion ring, its producer cursor, the
  request consumer cursor, `REQ_DOORBELL_SUPPRESSED` (header offset `0x280`,
  `u32`), the capset mask, the 16-byte PCI identity block (header offset 64,
  `DvmGpuRpcIdentity`) and `DVM_READY`. Both suppression words are advisory
  cache-line-separated Dekker hints where only exact value `1` suppresses the
  peer doorbell (`0` or any other value rings); the control ring uses the same
  `SeqCst` publish-then-check / clear-then-recheck handshake as per-context
  SPSC rings (`CMP_DOORBELL_SUPPRESSED` stays `0` while any waiter sleeps or
  holds a `FenceWaitGuard`, bumping `IRQ_COUNT` on the `1 -> 0` transition so
  `epoll_wait` re-scans once). The flags word is shared; both sides use atomic
  OR/AND. The worker publishes capset mask and identity before `DVM_READY`; a
  header whose `DVM_READY` is set without a valid identity is invalid, and Ring0
  reads the identity only after observing readiness.
* A record carries no pointer. Payload and response bytes live in a heap slot
  chosen by index; the requester owns the slot until the completion arrives.
* Admission and request-cursor publication are under the same state lock.
  The request record and slot bytes precede its release publication. RustOS
  copies a completion ring record before publishing consumer credit.
* Completions are matched by exact `(ticket, op, context)`, including after
  abandonment. A timed-out call keeps its slot until the matching late
  completion (or indefinitely if the worker died); a foreign reply does not
  allow reuse. Tickets cannot wrap.
* Ring0 reserves an `EXECBUFFER` scoreboard slot before publishing the
  request. The DVM reserves a watcher slot before the fenced DRM ioctl;
  if that slot is unavailable, it returns `-ENOBUFS` without issuing the
  ioctl. Either pre-submit credit failure is exposed as `EAGAIN`, without
  losing the context. There is no post-submit synchronous wait fallback
  on the DVM worker. It publishes the exact successful reply (`results[0] = 1`)
  before arming the watcher, which then posts `FENCE_SIGNAL` on the same
  ticket. Ring0 grants the reservation as it drains the reply. A signal
  must match an already-granted `(ticket, context)`. Abandonment and close
  retire observation credit without canceling the real Linux fence; a
  timed-out ioctl's separate payload slot stays in custody for its exact
  reply. The watcher reads signed `sync_file` status, not just fd readiness.
* Concurrent fence waits use a bounded, non-displacing IRQ registration
  table. The interrupt bumps the epoch before taking the active bitmap;
  the post-scheduler-arm epoch recheck pairs with that sweep. A changed IRQ
  epoch also ends the outer sleep slice, including for an unrelated ticket.
  Otherwise the unchanged epoch snapshot would keep canceling every arm and
  repeatedly probe the queue until the 20 ms recovery deadline. Waiters
  recheck the exact ticket and active provider generation under the state
  lock before sleeping on a fresh epoch. Coalesced/missed interrupts or full
  registration retain the bounded recheck; neither a hint nor a timeout can
  prove successful execution.
* A render fd serializes whole ioctls, including multi-request staging and
  fence waits. The worker serializes operations of one context; transport
  clients must not overlap requests on a context outside a defined wait path.
  The one defined overlap is `EXECBUFFER` staging: up to four copy-only
  `TRANSFER_TO_HOST` chunks of disjoint shadow ranges may be outstanding
  (`submit_for_generation`/`wait_for_generation`). The worker may run them in
  any order; Ring0 settles every one of them, success or not, before the
  submit or any error return. An unwaited `GpuRpcCall` abandons its entry
  exactly like a timed-out call.

Per-operation words are in the module documentation of `gpu_rpc.rs`.

## Verified facts the design depends on

* The pinned Linux 6.12.94 virtio-gpu render node supports 3D, `CONTEXT_INIT`,
  capsets virgl (1) and virgl2 (2), fenced `EXECBUFFER` (`sync_file`) and
  `TRANSFER_FROM_HOST` readback (`kvm-smoke --gpu-render-selftest`).
* Non-blob transfers require `stride == layer_stride == 0` (`EINVAL` otherwise);
  RustOS computes byte ranges from the virgl format table and chunks to the
  slot size.
* A foreign PRIME fd cannot be imported into a virtgpu resource (`ENODEV`);
  display staging must copy through `TRANSFER_FROM_HOST`.

## Compat render node

* Route: `vfsd` classifies `/dev/dri/renderD128` (rdev 226,128) as
  `VFS_DEVICE_ACCESS_DRM_RENDER` (unchanged value `0x0105`). The common compat
  `render_node` owner authorizes every open through `devmgrd`
  (`DEVMGRD_RENDER_OP_OPEN_ADMIT`, carrying the kernel-attested
  `verified_pool_window().bytes` in `pool_bytes` so `devmgrd` clamps
  `max_gpu_bytes`/`max_visible_bytes` to the usable pool capacity after
  headroom reservation, failing closed on quarantine/cap or reopen handoff) and
  passes the admitted grant (`max_buffer_objects`,
  `max_gpu_bytes`, `max_visible_bytes`, `max_submits_per_sec`, `lease_token`) to
  `virtgpu_render`. Closing the final fd sends `CONTEXT_DESTROY` and
  `DEVMGRD_RENDER_OP_CLOSE_RELEASE` (recording a fault strike if the context was
  lost to timeout/execution/protocol failure). The fd lookup pins the exact
  open description before leaving the process table for ioctl RPC; mmap
  resolves the same type under its MM commit guard. The virtio adapter neither
  authorizes opens nor re-looks up the fd. It is currently the only backend.
* Provider custody: `rustos-dvm-gpu-rpc` increments the shared-header
  `generation` monotonically before publishing `DVM_READY`; `dvm_gpu_rpc` and
  `virtgpu_render` bind calls and fence waits to that provider generation so a
  restarted worker cannot receive stale contexts or handles. `ENODEV` before
  publication on a never-bound render fd leaves discovery retryable on that
  fd. A bound generation disappearing or an unavailable completion after
  publication still loses the context, even on the first call.
* State: one `RenderFile` per admitted open file description (`RemoteVfsOpenDescription::
  device_state`), shared by dup/fork, dropped with the last close. It owns the
  DVM context id and the buffer-object table. Context IDs do not wrap. Dropping
  cannot sleep, so the context id is queued and `CONTEXT_DESTROY` is sent by
  the next ioctl. Reused GEM handles receive new mmap offsets; an mmap pins
  the shadow while the object table lock still excludes `GEM_CLOSE`.
* Buffer objects live in the DVM. A guest "shadow" (a shared region) is created
  on `MAP` or the first transfer and is what `mmap` maps. The worker keeps one
  whole-object mapping per table handle (sized by `RESOURCE_INFO`) for
  `TRANSFER_COPY` and unmaps it when the handle leaves the table or the context
  closes; a handle the table does not name uses a temporary prefix mapping.
* Every render file emits one `virtgpu-profile:` debugcon line per active
  second: per-ioctl counts/time, request-slot wait, channel calls and bytes,
  fence time, and exec shadow objects/whole/up/down bytes. A transfer copies the
  touched byte range across the channel (`TRANSFER_COPY`) around the real ioctl.
  The range is computed from the virgl format table so that it covers both
  readings of how the host applies the box origin; unknown or block-compressed
  formats are refused with `EINVAL`.
* `stride`/`layer_stride` must be 0 (the guest kernel's own rule).
* An ambiguous transport failure or an execution/fence error marks that render
  file lost. Local close is still allowed; no subsequent ioctl uses potentially
  stale provider state. Timeout is not proof of GPU quiescence.
* Every `EXECBUFFER` requests and checks a real host fence, even when the caller
  does not request an fd. The optional Linux `sync_file` is published only after
  successful execution and shadow readback. It is immutable, pollable,
  transferable over `SCM_RIGHTS`, and supports `SYNC_IOC_FILE_INFO`, terminal
  merge, and deadline hints (no pending work to accelerate). A completed
  `sync_file` may also be supplied as an in-fence; a guest fd is never replayed
  as a DVM fd. The DVM kernel sets an error on an exact failed control-response
  fence before signaling; the worker reads signed `sync_file` status. The VMM
  never completes a fenced request if fence creation failed.
* Refused with `EINVAL`/`ENOTTY`: blob resources, foreign or pending in-fences,
  syncobjs, `NUM_RINGS` contexts, KMS ioctls. No asynchronous guest fence is
  claimed. The native render probe transfers an out-fence, closes its original
  fd, queries and merges it, then reuses it on a fenced clear before readback.
* `DRM_CAP_PRIME` returns `DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT` when
  the DVM worker is ready. `DRM_IOCTL_PRIME_HANDLE_TO_FD` forwards `OP_PRIME_EXPORT`
  and installs an unforgeable `KernelHandle::VirtgpuPrime` capability fd
  (`st_rdev = VIRTGPU_PRIME_STAT_RDEV`, pinned to `(provider_generation, export_id)`);
  dropping the last capability reference asynchronously retires the export via
  `OP_PRIME_RELEASE`. An exact successful reply to an abandoned export also
  retires the export in its original provider generation. `DRM_IOCTL_PRIME_FD_TO_HANDLE`
  imports a live `VirtgpuPrime` capability and records both the GEM handle and
  its real virtio-gpu resource ID (`OP_PRIME_IMPORT`). Reimport of the same
  object into the same DRM file returns the existing handle; one `GEM_CLOSE`
  closes it. A failed ioctl copyout rolls back only newly installed custody.
* Inside the DVM, `rustos-dvm-gpu-rpc` serves `SCM_RIGHTS` `dmabuf_fd` lookup by
  `(generation, export_id)` on `/run/rustos-dvm/gpu-rpc-prime.sock` (`0600`) to
  `rustos-dvm-display` on the same `virtio_gpu` device; `uiserver` passes
  `VirtgpuPrime` fds in `DISPLAY_IOCTL_GPU_SUBMIT_EXT`. Ring0 matches provider
  generation, dimensions, pitch, channel layout, and extent against the
  capability before stamping a source and holding it through slot completion.

## Render-node identity (`/sys`)

libdrm, and so Mesa's loader, GBM and Chrome's render-node finder, classify a
render node from `/sys/dev/char/226:128/device/*`, never from the node. The
worker reads the PCI ids and slot of the virtio-gpu device it opened through
its own libdrm (`drmGetDevices2`) and publishes them in the header identity
block. Ring0 returns them to `vfsd` through `PROC_FACTS_OP_RENDER_IDENTITY`
(`ENODEV` until the worker is ready) and `vfsd` serves
`services/vfsd/src/sys_render.rs`: `uevent` (`MAJOR/MINOR/DEVNAME`), and under
`device/`: `drm/renderD128`, `subsystem` (a link whose last component is
`virtio`), `uevent` (`PCI_ID`, `PCI_SUBSYS_ID`, `PCI_SLOT_NAME`), `vendor`,
`device`, `subsystem_vendor`, `subsystem_device`, `revision`. When the worker is
not ready the node tree does not exist (only the empty `/sys/dev/char` and
`/sys/bus`). The tree is deliberately flatter than Linux's (no symlink
traversal in sysfs, no `/sys/class/drm`, no KMS or `card*`), and nothing in it
is invented: every value is the real device's.

## Native render node over the GPU pool (A0v, implemented, not booted)

A second backend of the same node. When the worker sets `POOL_READY` without
virgl capsets (`capset_mask == 0`) and publishes a valid `DvmGpuPoolDescriptor`
at header offset 128, `render_node::admit` installs `amdgpu_render::RenderFile`
instead of the virtio backend. The worker opens one native DRM render fd per
context (`CONTEXT_CREATE` with `DVM_GPU_RPC_CONTEXT_NATIVE`). Contract:

- Ops: `DRM_IOCTL` (whitelisted flattened struct only), `BO_SHARE`,
  `BO_UNSHARE`, `POOL_RELEASE_GENERATION`; wire layout in
  `libs/driver-domain-protocol/src/gpu_pool.rs` and `gpu_rpc.rs`.
- RustOS ioctl subset: `GEM_CREATE` (billed against the grant before the DVM
  is asked), `GEM_MMAP` (the only call that pins and shares), `GEM_CLOSE`.
  Everything else, including `GEM_USERPTR` and command submission, is `ENOTTY`.
- A shared buffer's pages are untrusted until Ring0 validates them (inside the
  verified virtio-pmem window, exact size, no page held by another lease) and
  maps them under a lease; `munmap` drops the lease only after the TLB
  shootdown, and `BO_UNSHARE` follows. See
  [A0v design](../chrome-gpu-a0v-pool-window.md) for ordering and revoke rules.
- `WINDOW_QUIESCENT` (RustOS-written, header 0x200): the DVM must not accept
  `BO_SHARE` for a provider generation before this word is at least that
  generation. RustOS writes it only after every mapping of older generations
  was unmapped.
- Validation: host tests only so far (`cargo test -p kernel-ps pool_lease`,
  `-p driver-domain-protocol`, `-p kernel-compat amdgpu`). No KVM boot and no
  real amdgpu has exercised it.

## Virtio-gpu render node over the GPU pool (`pool=virtio`)

When the host attaches the shared GPU pool window to a virtual virtio-gpu
topology, it passes `rustos_gpu_pool_window=<gpa>,<bytes> rustos_gpu_pool_virtio=1`
on the DVM kernel cmdline (xtask does this automatically for non-physical
`--dvm-gpu-rpc` runs). `S48rustos-dvm-net` loads only `rustos_dvm_gpu_share`
(never `rustos_gpu_pool_sim`), and `rustos-dvm-gpu-rpc` publishes **both**
virgl capsets and `POOL_READY` + `DvmGpuPoolDescriptor`.

* Because `capset_mask != 0`, `render_node::admit` still selects
  `RenderNode::Virtio`.
* The DVM worker wraps `DRM_IOCTL_VIRTGPU_RESOURCE_CREATE` in
  `set_mempolicy(MPOL_BIND, pool.node)` / restore `MPOL_DEFAULT` so `drm_gem_shmem`
  BO pages allocate on the pool NUMA node; `rustos_dvm_gpu_share` still rejects
  any page outside `[dvm_gpa, dvm_gpa + bytes)` with `-EXDEV`.
* On `VIRTGPU_MAP`, `virtgpu_render` calls `OP_BO_SHARE`, claims the verified
  WB extents through `pool_lease`, and stores `ObjectBacking::Pool(lease)`
  instead of creating a Ring0 `virtgpu-shadow` memfd or downloading initial
  bytes. `mmap` installs `RenderMappingHold::Pool(hold)` directly.
* On `TRANSFER_{TO,FROM}_HOST`, pool-mode BOs without a shadow issue one
  metadata-only `DVM_GPU_RPC_TRANSFER_IOCTL` request with `NO_SLOT` (no
  `TRANSFER_COPY`). `EXECBUFFER` skips shadow staging, uploads, readbacks, and
  delta copies for `ObjectBacking::Pool` objects.
* When no pool is published (`!gpu_rpc::pool_ready()`), `virtgpu_render` keeps
  its existing `ObjectBacking::Shadow` fallback unchanged.
* Host/KVM verification (2026-12-26): 1-vCPU `--dvm-gpu-rpc` (`virtgpu: PASS
  (13 checks, 0 failures)`) and `--mesa-virgl-probe` (`virtgpu: PASS (17 checks,
  0 failures)`, `pool=virtio`, `exec_shadow=0/whole0/up0B/down0B`,
  `shadow_sync=0B`, `shadow_copy=read0us/write0us`). Multi-vCPU/Chrome
  re-qualification remains open.

## Not built (disconnected)

Asynchronous fence objects, `Venus`/`amdgpu` native-context DVM worker, Chrome sandbox separation
(`--no-sandbox` remains), and seamless live recovery of active contexts across
DVM or RustOS restart. Interactive `kvm-run` (and VS Code F5) attaches
`RSDVMGR1` alongside DVM networking by default (opt out with
`--no-dvm-gpu-rpc`), while `kvm-smoke --dvm-gpu-rpc` and
`--chrome-gpu-launch-probe` remain offline smoke lanes.

- A virtio BO's CPU shadow uses a private fixed-size memfd, charged to the
  allocating Job and accounted against the render file's visible-byte grant.
  It uses ordinary pages, not contiguous IPC regions or their 64-object
  quota. There is no backing fd for the application to resize. A failed
  initial download publishes no mapping; the first successful `MAP`/transfer
  installs the initialized backing. `GEM_CLOSE` invalidates the render token,
  but mapped pages remain charged and accessible until the last mapping drops.
- EXECBUFFER synchronizes only the shadow bytes the host can touch while
  running the stream (`virtgpu_render/exec_sync.rs`, audited against
  virglrenderer 1.3.0): for `COPY_TRANSFER3D` the backing operand is
  normally uploaded, and read back only for `READ_FROM_HOST`. A base-level
  packed 32-bit 2D render-target read into otherwise untouched STAGING
  backing needs no upload: the fence gates publication of exactly the
  overwritten bytes. Padded or unproven layouts and mixed uses of the same
  backing retain the upload and delta path. `TRANSFER3D`,
  `RESOURCE_COPY_REGION` operands, inline writes into staging/custom objects,
  `VIRGL_BIND_CUSTOM` (query results) and imported objects are synchronized
  whole; any command outside the audited table, or a malformed stream,
  synchronizes every listed mapped object whole. Before this, every mapped
  listed BO was copied both ways on every submit (~920 MB/s, 85% of Chrome's
  GPU thread, for 3840x2160 VP9). Preserving read-back chunks keep the exact bytes sent
  until the fenced readback (at most the visible-byte grant, in chunks of at
  most one slot). The single receive scratch buffer is at most one
  additional slot; send scratch is scoped to the pre-submit staging phase.
  After the execution fence, up to four copy-only readbacks may be queued,
  and are settled in order. When extra transport credit is unavailable the
  caller settles its current requests instead of blocking while holding
  slots. On error it settles submitted requests without publishing later
  data; the context is lost if its shadows no longer reflect GPU writes.
  All readbacks require exact replies. Preserving readback
  copies only runs that differ from the original upload. CPU changes to other bytes, including
  neighbors in the same cache line, are not overwritten. The submit fence is
  published after this copyback. This does not synchronize competing CPU and
  GPU writes to the same bytes. A failed fenced readback loses the context.
- Explicit TRANSFER remains the caller's request to publish the whole target
  range. The real ioctl is on chunk zero, last for upload and first for
  download. `WAIT` checks completion only; it never writes to the CPU shadow.
Render-to-display presentation uses `PRIME_HANDLE_TO_FD` + `zwp_linux_dmabuf_v1` external virgl sources when imported by `uiserver`.

`DISPLAY_IOCTL_GPU_SUBMIT_EXT` uses the same descriptor-authorized presentation
route as `DISPLAY_IOCTL_GPU_SUBMIT`. Source zero is the compositor's atlas and
binds the submission envelope to the slot, generation and acquire value.
Additional sources do not change that binding: the kernel separately validates
and retains each PRIME handle and supplies its provider-generation/export key.
The offline Chrome probe requires the local page's fenced virgl WebGL2 readback,
eight alternating visible/occluded query results, an external DVM draw, and the page's canvas
colors in DVM scanout; a configure, Wayland commit, or nonblank desktop alone
is not a pass. The virtio ioctl probe independently requires `WAIT` to leave
unsubmitted writes intact across the slot boundary, and tests 72 live small
mappings including access after `GEM_CLOSE`.

For interactive qualification, start the rebuilt image with F5, play the
same video at the same resolution and maximize/fullscreen it. In
`build/kvm/rustos-debugcon.log`, `virgl-dmabuf import accepted` shows Wayland
admission; in `build/kvm/linux-dvm-serial.log`, `virgl-dmabuf draw submitted`
shows submission of a non-atlas GPU draw, not successful scanout by itself.
Check that presentation completions continue, compare Chrome's dropped-frame
counter and the relay's `frame_hz_milli` against the pre-change run, and check
for repeated `AtlasFull` fallback, GPU errors, or unexpected visual corruption.

The Loom/Shuttle witnesses execute production cursor and exact-key helpers
with a modeled peer and state lock. herd7 checks the request publication and
completion credit edges against weakened controls. This covers neither real
DMA/IRQ or Linux fence delivery, nor shadow/PRIME backing or provider recovery.
The isolated DVM render self-test verifies that a rejected command produces a
terminal `-EIO` in its `sync_file`; Chrome qualification rejects unexpected host
DRM errors independently. Transfer ioctls still use object-level `WAIT`, not
an exported fence carrying that transfer's individual error.
