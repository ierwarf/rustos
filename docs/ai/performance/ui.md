# UI runtime performance and hardening

[Contract index](../performance-hardening.md).

Cursor sprite support is derived from the May 2026 alpha atlas in the build
script. Both texture raster and GPU damage use each sprite's conservative
bilinear support; they no longer scan the 1,220,000-byte atlas on first use.
Eight fresh native release processes per revision measured a median first
bounds lookup of 1.14 ms before and 9.4 µs after. A fixed 512-motion uncached
raster workload measured 108.2 vs 110.0 µs per raster; no steady-state win was
established. This is not a measurement of display or input latency.

Chrome 4K60 VP9 (`kvm-smoke --chrome-4k-probe`) is bounded by the forwarded
virgl path, not by the compositor or DVM: Chromium paces viz on swap acks, so
Chrome's GPU thread time inside `EXECBUFFER` sets the frame rate. Read it from
`virtgpu-profile:` (per render file, per second) and from the callback
profile's `client_avg_us`/`client_late`. Range-precise shadow sync, persistent
DVM transfer maps and pipelined uploads took the probe from 216/482 to 1/480
dropped frames; see [gpu-rpc](../abi/gpu-rpc.md) and the 2026-12-14 handoff.

## UI Runtime

- Rootd's early and steady-state supervisor loops and runtimed's session-owner
  loop drain up to the shared 32-request already-queued control budget per
  turn. An early rootd turn with no control-plane progress may wait within a
  250 ms readiness-supervision window, but rechecks exact core endpoints every
  10 ms and stops as soon as they are ready. Twenty unready windows retain the
  existing bounded supervision budget; active control turns can also spend a
  poll, so this is not a five-second wall-clock guarantee. Restart backoff is
  separate and is never shortened by readiness publication. Lifecycle/restart and runtimed's
  catalog/launch/socket owners run after each bounded burst. Sleeping or
  re-entering those slower owners after every single registration, checkpoint,
  or session request serializes a synchronous dependency chain; draining
  without a bound can starve those owners instead.
  After bootstrap, an empty rootd turn sleeps for the ABI-owned 10 ms
  supervisor interval through the root-supervisor timer broker. A yield-only
  idle loop is forbidden: it leaves a System-class task permanently runnable
  and steals CPU from the display/input causal chain on every vCPU.
  Initd, runtimed, and netd's eventless INET readiness lane likewise use a
  10 ms minimum steady-state observation cadence. Their former 1–2 ms timers
  generated more than a thousand unrelated wakeups per second on a two-vCPU
  guest. This is a bounded bridge until those heterogeneous sources share an
  event wait object, not permission to widen synchronous IPC deadlines.
  Runtimed never enters its `wait4(WNOHANG)` reap path while its authoritative
  running-child set is empty (standalone `procd` is retired; `wait4` executes
  in Ring 0). Child activation is gated on publication into that set, so the
  empty set proves that no reap is possible, avoiding unnecessary reap work
  across catalog, launch, and UI turns during SMP startup.
  Loaderd's process-prepare broker likewise performs no reverse IPC.
  Loaderd already owns ELF/PE image admission and its exact `PROCESS_LOADER`
  capability owns the bounded prepare handle; the retired `procd` format-echo
  request added no policy and could close `procd -> loaderd -> procd` when an
  exec raced an ordinary spawn, holding both receive owners until the
  five-second control deadline. The relative-exec KVM witness reproduced that
  cycle with `reap_us=5,003,496`; after removal, the same app replaced PID 58
  and exited zero while the concurrent launch turn's largest observed reap was
  85,270 us.

- The v2 `uiserver: update tick` record fits in one 256-byte debugcon chunk
  even with saturated counters. It carries a consecutive window sequence,
  elapsed time, frame/input counts, submitted and logical cursor positions,
  backlog, sticky health flags and scheduler demotions. New KVM acceptance
  must not splice those records with verbose, asynchronously emitted profiles
  or bridge a dropped/truncated window. Sticky failures are not reset by a
  second of recovery.
- Generic and typed slow-IPC diagnostics each emit at most one representative
  sample per second. Typed terminal failures have a separate one-per-second
  lane, so an earlier slow success cannot hide the failing call. A rate-limited
  failed VFS poll control record includes its exact query subtype and epoll
  token, so CREATE/SNAPSHOT/CTL/retire can be distinguished without enabling
  an unbounded trace. The synchronous debug sink cannot
  become an overload amplifier; aggregate counters and milestones retain the
  dropped volume.
- Fixed-envelope sleep/clock validation is local compat timer substrate;
  retired syscalld time-policy operations and per-process admission caches are
  not on these hot paths. A service never routes its own timer backoff through
  its own IPC endpoint.
- Detailed `uiserver profile: ...` and cursor/render pipeline diagnostics stay
  behind `RUSTOS_UI_PROFILE=1`.
- With the profiler on, each second with at least one `wl_surface.commit` pixel
  transaction adds `uiserver profile snapshots: jobs full kb preads us_avg/max
  wait read conv pickup apply total`: submit until a worker started (`wait`),
  time inside `pread` (`read`), other worker time (`conv`), worker done until
  the UI thread began applying (`pickup`), UI-thread application (`apply`) and
  submit until applied (`total`). `map_us_sum/max` is the output-mapping share
  of full-buffer `apply`. Workers read no clock when profiling is off.
  KVM, 800x520 1x client on the default 2x output: the first full-buffer commit
  cost ~15 ms in `map_buffer_for_output` (per-pixel bilinear), and ~3.7 ms after
  it resampled each source row once. A full snapshot now carries its output
  mapping computed on the snapshot worker (`Premapped`, counted in `conv`); the
  UI thread uses it only if the buffer mapping, viewport and output scale still
  equal the live ones, otherwise it maps again (and reports mapping errors).
  KVM full-buffer `apply` on the UI thread: max 17.5 ms before, 0.13 ms after;
  the ~5 ms mapping now runs on a worker. 2 samples per run, so treat it as a
  direction, not a distribution.
  It is a separate short line so it fits one debugcon chunk and the summary
  line's fields stay unchanged.
- Profile summaries are emitted after accounting through the bounded,
  nonblocking diagnostics queue (`sys::profile_line`). Queue saturation may
  lose records and must fail the host's sample gate. Once-per-second liveness
  heartbeats instead use the kernel's try-lock debugcon path and never wait for
  a User-class observability relay that strict-priority scheduling can starve.
  A contended debugcon attempt is dropped; insufficient evidence is a
  conservative KVM failure, never fabricated FPS success.
- `cargo xtask bench --suite core_gui` additionally requires the exact private
  probe selector before enabling fixed-capacity input/completion accounting.
  After 16 completed warmup input-bearing GPU frames, it records all 128
  measured frames without formatting or output. Cursor-moving input drains
  retain their oldest consumption time through backpressure; several drains
  may coalesce into the latest cursor scene. A ticket attaches to the actual
  pending frame before any synchronous first-frame retirement and completes
  only after both compiler render/present receipts validate. Export begins
  after the batch freezes. Missing/duplicate/reversed records, input loss,
  cancellation or provider changes reject collection. This measures UI
  consumption to observed DVM completion including polling delay, not CPU
  submission, key echo, physical scanout, Linux parity or a shipping gate.
  See [the complete benchmark contract](../../benchmarks/core-path-bundle.md).
- The KVM-only self-test publishes its axis-aligned 192-pixel square source on
  a cumulative 15 ms cadence and sends it through the L0-owned input ring. The
  end-to-end contract uses exact aggregate rates across three consecutive
  active windows: at least 55 accepted events/s and 50 presented cursor
  moves/s, with an 80% floor in every constituent window, zero
  drop/slow/error/backlog, no input gap or age over 50 ms,
  exact logical/presented cursor agreement, and at least 96 pixels of travel on
  both axes. It also requires three DVM samples at or above 60 FPS with
  publish-to-page-flip time no greater than 12 ms. On the physical direct-import
  acceptance path, the DVM relay imports the three immutable, page-aligned
  source slots as DMA-BUF KMS framebuffers. It
  submits the chosen slot in a nonblocking atomic page flip without a relay CPU
  copy, keeps the new front pinned, and releases only the old front after the
  replacement page-flip event. An accepted DMA-BUF import or atomic ioctl is
  never a presentation claim; only the page-flip event completes scanout.
  The virtual Cloud Hypervisor path (`virtio_gpu` + `VIRTIO_GPU_F_RESOURCE_BLOB`
  + `/dev/udmabuf` over a sealed `O_RDONLY` `memfd`) now uses the same
  `source-path=dmabuf zero-copy=1 staged-damage-copy=0` direct-import contract;
  the former `staged-copy` fallback has been removed. Its virtual acceptance
  still does not substitute for physical AMD/Intel direct-import, sustained
  physical rate, or reset/revoke hardware proof.
  The physical contract must pass on an admitted assigned GPU; no CPU-copy or
  shadow-buffer substitute qualifies as physical zero-copy evidence.
  For NVIDIA, the open modules and both requested GSP images must have the same
  release identity, KMS must report the assigned PCI function as its DRM owner,
  and only page-flip events on the physical connector count as presentation.
- The RustOS-to-DVM snapshot copy keeps a bounded damage history equal to the
  fixed slot count. An exact-predecessor slot receives only the current damage;
  an older released slot may be reconstructed by the complete contiguous
  damage history from its retained content epoch to the new epoch. Missing,
  discontinuous, invalid, or topology-changing history forces a complete
  snapshot. Reconstruction preserves disjoint rectangles and merges only
  rectangles that actually overlap. It must never replace distant cursor and
  client damage with their atlas-wide bounding box; exceeding the protocol's
  bounded rectangle count fails over to one explicit full snapshot instead.
  At steady state uiserver selects the completed slot with the lowest
  reconstruction cost and refuses a stale slot when replay would touch more
  than one eighth of the atlas. It coalesces until a recent slot completes
  instead of converting a small interactive update into a multi-megabyte copy.
  Release authority remains cleared independently.
- The non-GPU fixed-pool path copies a full-width snapshot with one bounded
  contiguous bulk transfer when source and destination strides match. Falling
  back to one copy operation per scanline for that common case is a failed
  cold-frame latency gate; partial or padded rows retain the checked row-wise
  copy.
- Uiserver owns one page-aligned capability per DVM atlas slot. The verified
  pixel aperture is file-backed virtio-pmem RAM, not a register BAR; the
  kernel and user aliases are coherent WB, as is the DVM reader. The cold
  scene initializes and renders directly in the selected slot, then
  publishes the same full-atlas ABI v5 record. If the latest slot has fully
  retired, active frames patch its pixels in place. If a different released
  slot wins selection, use the CPU fallback and the bounded damage history
  to rebase the private snapshot and repair the target slot; fallback
  non-temporal stores still precede one publication fence. Never write to an
  in-flight slot, and invalidate the edited slot's predecessor identity on
  rejection. Ring0 validates capability, geometry and damage without a
  frame copy; a user mapping cannot cover the command or sibling pages.
  This removes the full CPU transport copy on the cold path, not all frame
  work. The staged virtio-gpu texture is populated only to the highest
  potentially sampled row, with a conservative sampling halo. The runtime
  refreshes damage in all resident rows even if they are currently hidden,
  and initializes every newly reached row in full from the accepted snapshot.
  This handles metadata-only draws into previously unused rows without sampling
  stale pixels. The transport still requires a full initial snapshot and the
  GPU operation still requires its render and present fences. The separately
  qualified physical amdgpu renderer instead samples imported DMA-BUFs.

  `staged_upload_pixels` counts actual texels passed to GLES and
  `staged_upload_us` measures the CPU-side GL upload calls, not a GPU-only copy
  throughput or physical scanout time. See the Linux
  [DMA-BUF synchronization contract](https://docs.kernel.org/driver-api/dma-buf.html),
  the [Virtio GPU blob protocol](https://github.com/oasis-tcs/virtio-spec/blob/master/device-types/gpu/description.tex)
  and [EGL format/modifier compatibility](https://registry.khronos.org/EGL/extensions/EXT/EGL_EXT_image_dma_buf_import_modifiers.txt)
  before enabling a distinct virtual DMA-BUF backend. A staged upload is
  never reported as zero-copy.
- The Linux DVM relay queues validated frame receipts to its completion worker
  through a four-entry, single-producer/single-consumer ring. Release/acquire
  publishes the payload and returns slot custody; the futex arm/recheck also
  covers stop. The worker owns the bounded RR scheduling window and submits
  `RUSTOS_DVM_DMABUF_IOCTL_COMPLETE` on the already-open device. Only the
  module validates the live atlas generation/context and publishes BAR2 plus
  the doorbell. Ring admission is **not** completion: the first frame waits
  for the ioctl, later frames drain asynchronously, and RustOS releases a
  lease only after its exact completion query. Failure cannot advance tail.
- A `wl_shm` client that redraws a static surface under pointer motion must
  damage only the clipped union of the previous and current pointer marks.
  Switching between fully redrawn buffers does not justify full-surface
  damage: unchanged pixels are identical and remain outside the compositor
  copy. Semantic changes to the target, score, layout, or initial buffer still
  force full damage. A profile-only callback commit with no content change
  carries no fabricated damage. Undelivered physical damage accumulates until
  the compositor consumes it; an undamaged attach or callback cannot clear it.
  An unchanged mapping with a whole-number nearest-neighbor upscale patches both
  the retained original and its physical image from the same clipped SHM read.
  Mapping changes and unsupported transforms/crops still use a full snapshot.
- Retained GPU console layers are versioned independently from scene topology.
  Any nonempty content damage, including a default update extended by console
  refresh, marks the retained scene dirty. Terminal output refreshes only that
  layer's atlas rectangle without requiring window motion; it must not change
  the structural scene signature and trigger an atlas rebuild. A terminal
  caret-only update patches the cell if the atlas has the exact preceding
  console version, otherwise it refreshes the layer. Pointer-only changes
  preserve texture reuse; a new cursor raster uploads the union of its old
  and new alpha support so vacated pixels become transparent in every slot.
- A clock tick advances desktop pixel content but not the full chrome version.
  In a retained GPU scene, repaint the clock block and patch only its visible
  desktop fragments, without touching padding or the disjoint dock backdrop.
  Chrome, geometry and other structural changes still use the rebuild path.
- Window position is command metadata, not atlas topology. A drag updates the
  exact capability-bound texture layer's destination rectangle without
  allocating, rasterizing, comparing, or copying the 2048x2048 atlas. Identity,
  focus, visibility, ordering, or dimensions still invalidate the retained
  binding and fail closed into a structural rebuild. The structural reuse
  signature must therefore exclude only `frame.x` and `frame.y`.
- Until the DVM exports an authenticated vblank deadline, uiserver submits on a
  cumulative 15 ms cadence. This gives nominal 60 Hz scanout 1.67 ms of
  bounded scheduler/render headroom without accumulating timer credit or
  bursting missed frames. Pending visual input may advance one retired slot,
  never closer than half an interval to its predecessor. Charge the full
  interval against the cumulative clock even on that early submission;
  a callback or capacity retry cannot borrow. After interactive work leave
  up to one nominal scanout from its start for client-only updates to merge
  with fresh input, without delaying the input slot. When two periodic input turns
  arrive at the same phase just ahead of a fully borrowed slot, advancing
  both clocks by 15 ms would repeat that wait forever. Coalesce one turn
  (bounded by the regular deadline and one nominal scanout from observation)
  to repay lead and regain alignment. No retry extends that hold; preserve
  the oldest timestamp even if two drains contribute to the resulting frame.
  WayClick remains in the ordinary User class and
  declares a 1,000-microsecond fair-share weight; it receives no System-class
  admission. Its sustained gate uses exact aggregate counts across contiguous
  windows, requires every window to retain at least 80% of the target, and
  rejects any callback gap over 50 ms.
- The background worker prepares the wallpaper's premultiplied glass rail
  together with each wallpaper generation. The UI owner retains the prepared
  surface across launcher repaints and recomputes only if clipped geometry
  or radius changes. Replacing/invalidation of the wallpaper also replaces
  or drops its rail. The fixed blur radius preserves integer rounding.
- A launcher refresh during a staged chrome build preserves the incoming
  wallpaper and rail; the build rechecks its launcher signature. Launcher
  count is chrome, not window geometry. On incremental full-desktop relayout,
  only an exact match of both source and atlas rectangles may retain an old
  desktop version. Advance the pending version in idle slices of at most 64
  rows, then update the dock. Keep unpublished row damage across relayout:
  the local atlas may already differ from the last submitted snapshot.
  A cold or forced snapshot still initializes the entire atlas. Cold chrome
  uses the worker seed, one rail/launcher step per dispatch. The private,
  cleared first slot receives at most 64 desktop rows per turn before the
  scene build. A content change restarts that copy; a geometry change or
  failed build invalidates reuse. Full damage is mandatory on activation.
  The boot invitation worker may hold the provider lock during atlas setup.
  A transient `ENODEV`/`EAGAIN` on the display snapshot, GPU descriptor or
  atlas allocation drops the partial attempt and retries from the generation
  check under the existing readiness deadline. Do not retry stale generation,
  malformed geometry or mapping failures as if the provider were busy.
- A layer-topology change (for example the first Wayland surface) rebuilds the
  service-owned atlas description, but an already-active compositor compares
  the rebuilt pixels with the retained atlas and copies only the exact changed
  bounds into the write-combined DVM slot. Initial activation still copies a
  complete snapshot. This prevents a new client from turning a small texture
  admission into a 16 MiB synchronous atlas transfer on the interactive loop.
- The input ingestion broker validates and copies one bounded batch into
  inputd with one user-memory transfer. Revalidating the same output range
  separately for every 48-byte record made ring consumption scale with event
  count and could fall behind an admitted 100 Hz pointer source despite the
  256-record turn bound.
- Wayland pointer motion is a latest-state stream, not an unbounded event
  queue. Uiserver emits at most one motion/frame group per 15 ms interval,
  while focus enter/leave remains immediate and a pending coordinate is
  force-flushed before a button transition. This bounds client dispatch work
  without changing click coordinates or ordering.
- A Wayland client publishes its initial registry request before entering the
  first blocking dispatch. It must not depend on an incoming event to flush
  the request that creates that event; later callback batches retain the same
  explicit post-dispatch flush ordering. Retirement of the final virgl buffer
  hold may queue a release outside protocol dispatch. The UI owner flushes
  that batch before sleeping without waiting for a new request, frame callback,
  or input event. This changes delivery only: all attachment, retained scene,
  and in-flight fence holds must still end before release.
- Uiserver's Wayland listener blocks on its registered epoll readiness edge;
  it does not probe `accept4` on a fixed cadence. The accept worker publishes
  bounded-queue ownership before signaling the coalesced UI wake, and the UI
  thread fails closed if a received stream has no matching ownership token.
  Client protocol dispatch likewise runs only for backend-fd readiness, a
  completed accept, server-generated input, or a due frame callback. An idle
  compositor turn must not issue empty VFS/NETD reads merely because a runtime
  or console deadline woke the UI loop.
- Wayland client admission calls the generic Linux `epoll_ctl(ADD)` path inside
  `wayland-server`. Persistent epoll create/ADD/MOD/DEL/retire/purge operations
  mutate checkpointed vfsd state and use the 5 s state-mutation lease, not the
  100 ms interactive rail (a short timeout leaves the outcome unknown). The 16 ms rail is reserved for non-consuming readiness queries; using
  it for control can reject a healthy accepted client under SMP contention.
  The exact INET/netlink socket reference acquired for ADD is now a local
  kernel count shared with dup/fork/SCM_RIGHTS and other descriptor pins; it
  issues no netd DUP IPC. Initial socket publication already reserves final
  CLOSE/ACK custody. The last local release queues one asynchronous close;
  failed close/ACK work retains that slot, rotates fairly and backs off under
  a shared 100 ms maintenance turn. Kernel cleanup authenticates its live task
  identity, so netd does not reject its ACKs as an unavailable `(0,0)` sender.
  This removes a source-backed reference-maintenance failure and foreground
  IPC tail; the Chrome stall reduction is unmeasured (static review only).
- The pre-catalog UI bootstrap reads only the signed Init environment registry.
  Its two service-local defaults are sealed in runtimed and are revalidated
  byte-for-byte against the generated launch catalog when that catalog is
  admitted. Boot must not scan every desktop entry through the DVM-backed VFS
  before spawning uiserver.
- `initd` orders that immutable runtimed/uiserver bootstrap before storaged.
  Mutable application discovery still fails closed until its DVM-backed VFS
  reads succeed; the first visible desktop no longer inherits an unrelated
  block-publication latency dependency.
- A failed catalog launch records a per-entry consecutive-failure count and
  applies bounded exponential backoff (100 ms base, 5 s cap; storage-not-ready
  starts at 250 ms). Success clears both the deadline and count. A failed
  loader/VFS/storage dependency therefore cannot turn three desktop entries
  into a 10 Hz spawn/log storm while still retaining automatic recovery.
- `cargo xtask kvm-run` is the real-use acceptance path: it enables no input
  self-test or private UI profiler. Startup requires an atomic three-buffer
  relay, an active RustOS provider, and a non-zero immutable source frame.
  On clean close it requires healthy idle ticks and an actual DVM pointer
  ingress marker emitted only after the host pointer enters the GTK window.
- The per-run KVM acceptance file is an immutable 256-byte private contract.
  Runtimed and uiserver read it with explicit offsets, so profiler injection
  cannot serialize on or mutate vfsd's durable open-description cursor path.
  Missing, oversized, malformed, or partially published contracts remain
  disabled; release images do not gain profiler authority.
- Under pointer stress, expected healthy markers are `input_errors=0`,
  `input_slow=0`, recurring `update tick`, and no watchdog/stall lines.
- A DVM input ring must be drained by inputd's MSI-X-woken, capability-gated
  ingestion worker, not by an application's poll/read cadence. The worker is
  the only non-UI helper permitted to retain the input service's System class:
  it owns a dedicated kernel wake slot rather than a shared app-poll slot,
  waits event-driven, drains one bounded 256-record broker batch, and yields
  before any recovery batch. The wake path registers the task, publishes the
  monotonic consumer wake generation, rechecks the cursor, then blocks. L0
  samples the generation only after committing the producer cursor and rings
  for each committed record; coalescing does not erase the cursor or require
  another record to finish a full drain. A 25 ms watchdog is an exception
  recovery path for dropped IRQs, not the reader cadence or a latency bound.
- Inputd decodes one fixed ingress batch in its sole worker and takes the
  policy queue lock once for ordinary event publication. It never holds that
  lock across the bounded netd session-authority call. A transient transition
  failure retains the decoded batch, decoder epoch, and exact unacknowledged
  revoke/grant suffix, then retries before publishing any following input; the
  state-changing netd/broker turn owns the interactive-control budget,
  not the 16 ms non-consuming readiness-query budget, while the absolute
  five-second deadline still exits fail-closed. Inputd process exit
  separately clears policy readiness and old-owner records before a
  replacement worker may rearm.
- Persistent uiserver input wait-set mutations are kernel state-mutation calls
  (5 s lease) with their own bounded per-call reconciliation. Startup retries only transient
  timeout, interrupted, or backpressure results within the existing five-second
  boot-control deadline; permanent shape/provider errors still fail immediately.
  This bounds recovery from a busy single-threaded policy server without
  converting retry into an unbounded success path.
- An interactive service's `TASK_WEIGHT_INTERACTIVE_FLAG` admits only its
  input/present and directly latency-bound workers. POSIX clone inherits that
  base class, so catalog loading, runtime polling, console refresh, logging,
  desktop generation, and untrusted Wayland accept workers must invoke the
  one-way `SYS_RUSTOS_SCHED_DEMOTE_SELF` before work. The KVM UI profile gate
  requires a nonzero `background_thread_demotions` count; a demotion failure
  exits uiserver rather than quietly running the wrong scheduling model.
  Demotion clears the base class, monotonically caps inherited permanent
  weight at `NICE_0_LOAD` (never raising an already lower weight), and rebinds
  the helper's own scheduling context from its parent service domain to the
  pre-admitted best-effort `USER_WORKLOAD_DOMAIN` (`0x1_000`, criticality 0)
  without resetting consumed credit or revoking an active reply-scoped IPC
  donation. The original executing pin transfers with domain membership; the
  thread retains its own sporadic-server ceiling and pending refills, even
  though the new shared domain has a full-period budget. A fresh admission
  cannot substitute for the pin when the final service debit exhausts credit.
  Exact synchronous service work instead receives only reply-scoped
  priority donation and direct handoff. This separates Linux CFS-style weighted
  fair share from the bounded message inheritance described by QNX Neutrino and
  seL4 MCS, so clone inheritance cannot become permanent service authority or
  exhaust the parent's service domain bank.
  Only the dedicated `uiserver-input-reader` (`UiThreadRole::InputReader`,
  sharing uiserver's now helper-free 6 ms/10 ms domain under
  `MAX_CONSECUTIVE_SYSTEM_DISPATCHES = 2`), the bounded one-shot GPU
  initialization and immutable boot-invitation workers (`UiThreadRole::BootstrapGpu`), and the initial desktop
  seed (`UiThreadRole::BootstrapDesktop`, which self-demotes before the full
  background build) retain uiserver's boot-critical class. `UiThreadRole::Protocol`
  (`wayland-accept`, `wayland-readiness`), `DisplayPolicy`, `Watchdog`, and
  `Background` remain demoted and billed to `USER_WORKLOAD_DOMAIN`
  (`background_thread_demotions` stays high: one fewer than before because only
  `uiserver-input-reader` moved out of `Protocol`).
- `kvm-smoke --gui-dvm-surfaces` admits one complete visible-desktop topology:
  it always attaches the production DVM block provider as well as the display
  control/pixel transports. Desktop executables are deliberately absent from
  the immutable early-system closure, so a display-only launch would otherwise
  produce permanent `ENODEV` retries and could never prove a user-visible UI.
  `--storage-dvm-only` remains the independent storage contract gate.
- The initial DVM invitation needs a complete boot snapshot. Between 64-row
  sky-gradient strips and worker launches, service the live FIFO with the same
  damage, first-input timestamp and handoff collector as normal dispatch.
  Clip the rows, not the gradient's interpolation span. The one-shot
  worker retains both display and surface handles through the ioctl. Input
  and protocol dispatch may proceed, but no surface write, provider handoff,
  or GPU submit may pass its success receipt. This does not grant frame
  callbacks or claim that the first compositor frame has been presented.
- CPU presentation is admitted only when it is the selected display provider.
  A mandatory DVM compositor in `Waiting`, or an active compositor holding its
  15 ms pacing deadline, retains the last valid front buffer and returns
  bounded backpressure. It must not reinterpret a deferred GPU turn as
  permission to perform a full 1600x900 CPU scene on the UI thread; that route
  both violated provider ownership and could trip the three-second UI watchdog.

